# aliasd as a complete mail server (Stalwart replacement)

The all-in-one image (`docker-compose.allinone.yml`) turns aliasd into a complete mail server:
real mailboxes, aliases with reverse aliases, spam filtering, automatic DNS and certificates
via Cloudflare.

## Components

| Process | Purpose |
|---|---|
| **Postfix** | MX (25), submission 465/587, per-address routing, DANE for outbound mail |
| **Dovecot** | IMAPS 993, mail storage (Maildir under `/data/vmail`, optionally encrypted), LMTP, quota, Sieve |
| **rspamd** | spam scoring (reject/junk/greylisting), SPF/DKIM/DMARC checks, DKIM signing for submission, send limits |
| **Unbound** | local validating resolver: DNS blocklists for rspamd, DNSSEC for Postfix (DANE) |
| **aliasd smtp** | aliases and reverse aliases |
| **aliasd web** | UI and API, autoconfig/autodiscover, MTA-STS |
| **aliasd worker** | Cloudflare DNS reconciliation (every 15 min), certificate renewal (every 12 h) |
| PostgreSQL, Redis | separate containers |

### Routing

```
inbound :25 ── rspamd ── Postfix ─┬─ account / extra address ──── LMTP ──▶ Dovecot (Sieve: spam → Junk)
                                  └─ alias / ra+… / bounces+ ──── aliasd ──▶ mailbox (local account or external)
client :465/:587 ── login (app password) ── rspamd (DKIM signature) ── Postfix ──▶ internet
```

- A domain can have **mailboxes and aliases at the same time**.
- **Extra addresses** (info@, contact@) are delivered straight into an account and may be used as sender.
- **Plus addresses** (`toddi+shop@`) work for accounts and aliases.
- **Sending as an alias** via submission is allowed (same owner). Replies to reverse aliases from a
  local account are DKIM-verified locally, so this works before DNS has propagated.

### Security

- **Mail clients log in with app passwords only** (one per device, revocable). The database only
  stores the SHA-256 hash, Dovecot checks it via SQL. Web login is separate (local with
  passkey/TOTP, or Cloudflare Access/OIDC).
- Submission: the sender must belong to the login (account, extra address or alias of the same owner).
- Port 25: own addresses as sender are rejected (spoofing); local senders only via submission.
- The client IP is removed from outgoing mail.
- Undeliverable mail stays in the queue for **14 days** (Postfix default: 5) before it bounces, so a broken uplink does not lose forwarded mail.
- rspamd signs **only** authenticated mail (`sign_local = false`); otherwise Docker NAT could make
  external mail look local.
- GTUBE and high spam scores are rejected during the SMTP dialogue (no backscatter).
- **Send limit per login** (`ALIASD_SEND_LIMIT_PER_HOUR`/`_PER_DAY`, default 200/1000): a stolen
  app password cannot push a spam wave through your IP. Above the limit clients get
  `451 4.7.1 Ratelimit … exceeded` and retry later. Inbound mail is not affected.
- **Read-only database user** `aliasd_mta` for Postfix and Dovecot: `SELECT` on the six tables they
  need, nothing else. Users, web password hashes and API keys are invisible to them. Created on
  start (the bundled Postgres allows that); if it is not possible, a warning is logged and the main
  user is used.

### Encryption

| Where | How |
|---|---|
| Mail client ↔ server (465/587, IMAP 993) | TLS ≥ 1.2 required, login only over TLS. Let's Encrypt certificate with an ECDSA (P-256) key |
| Other servers → your MX (25) | TLS ≥ 1.2 when the sender supports it. DANE (TLSA) and MTA-STS tell senders to insist on it |
| Your server → other servers | **DANE**: if the receiving domain publishes TLSA records, TLS is enforced and the certificate is pinned; otherwise opportunistic TLS |
| Stored mail | **mail_crypt** (optional, recommended): every message encrypted with AES-256-GCM, keys wrapped with a global EC key |
| Forwarded mail to mailboxes with a PGP key | OpenPGP/MIME end-to-end |
| Web passwords / app passwords / API keys | scrypt / SHA-256 hashes (app passwords and keys are random) |

#### Outbound DANE

On by default (`ALIASD_OUTBOUND_DANE=true`). Postfix runs with `smtp_tls_security_level = dane`
and `smtp_dns_support_level = dnssec`: for every receiving domain with DNSSEC and TLSA records
(Posteo, mailbox.org, web.de/GMX, many self-hosted servers) mail is only delivered over TLS to a
certificate matching the TLSA record – a man in the middle can neither strip STARTTLS nor present
a fake certificate. Domains without TLSA get opportunistic TLS as before.

DANE needs DNSSEC-validated answers, so the container uses its own Unbound as system resolver
(`/etc/resolv.conf` → `127.0.0.1`). Compose service names are not in public DNS: Unbound forwards
the hosts of `ALIASD_DATABASE_URL` and `ALIASD_REDIS_HOST` (plus `ALIASD_INTERNAL_HOSTS`) to
Docker's resolver. If your stack uses other container names inside the aliasd container, list
them in `ALIASD_INTERNAL_HOSTS`. With `POSTFIX_RELAYHOST` the smarthost does the checking and DANE
is not used.

#### Encryption at rest (mail_crypt)

```bash
# .env
ALIASD_MAIL_CRYPT=true
```

After the restart:

1. **Back up the key right away**: `data/aliasd/mail-crypt/private.pem`. Without it, encrypted
   mail cannot be read – there is no recovery. Keep the copy somewhere else than your mail backup
   (password manager, offline medium).
2. New mail is encrypted from now on. Encrypt existing mail:
   ```bash
   dc exec aliasd aliasd encrypt-mail --status   # how much is still plaintext
   dc exec aliasd aliasd encrypt-mail            # all accounts (repeatable)
   ```
   Each mailbox is copied through Dovecot (UIDs stay the same, clients do not download everything
   again), swapped in, mail that arrived meanwhile is synced over, and the plaintext copy is only
   deleted when nothing is missing. Open IMAP sessions of the account are disconnected once.

What it protects: stolen or decommissioned disks, snapshots, backups of `data/aliasd/vmail`
(as long as the key is not in the same backup). What it does not protect: a compromised running
server – Dovecot has to be able to read the mail. For that, use PGP for the mailboxes that need it.

### Web UI and API

- **English and German**: chosen from the browser language, switchable in the navigation
  (remembered in a cookie), or fixed with `ALIASD_UI_LANGUAGE=en|de`.
- **Passkeys** (Touch ID, Windows Hello, YubiKey) under "Mein Zugang". User verification is required,
  so a passkey replaces password *and* second factor. Users with a passkey but no TOTP can no longer
  log in with the password alone. Passkeys are bound to the host in `ALIASD_BASE_URL`: passkeys
  created via `http://localhost:8001` (SSH tunnel) do not work for `https://alias.example.com` and
  vice versa.
- **Admins need a second factor** (`ALIASD_REQUIRE_ADMIN_2FA`, on by default). Without TOTP or a
  passkey an admin lands on the setup page after login. `aliasd set-password --reset-2fa` resets
  TOTP and passkeys when the device is lost.
- **API keys with permissions and expiry**: "Bitwarden (create only)", "read only", "manage",
  "full access". A key in a password manager cannot list or delete aliases. Keys imported from
  SimpleLogin get "create + read".
- **Security headers**: strict CSP without inline scripts (htmx and Pico are served locally from
  `/static`, no CDN), `X-Frame-Options: DENY`, `nosniff`, Referrer/Permissions-Policy, HSTS over HTTPS.

## Cloudflare

### API token

Cloudflare dashboard → My Profile → API Tokens → Create Token (Custom):

| Permission | Used for |
|---|---|
| Zone → Zone → Read | finding zones |
| Zone → DNS → Edit | records, ACME DNS-01, DNSSEC |
| Account → Cloudflare Tunnel → Edit | only if `ALIASD_CF_TUNNEL_ID` is set |

Zone resources: all zones that hold mail domains or the MX hostname.

### What is managed automatically

For every active domain with "DNS automatisch" (automatic DNS):

| Record | Behaviour |
|---|---|
| `MX @ → ALIASD_HOSTNAME` | **replaces** existing MX records (this is the switch-over!) |
| `TXT @ v=spf1 …` | existing SPF gets `mx` added, includes are kept; without SPF, `v=spf1 mx -all` is created |
| `TXT dkim._domainkey` | DKIM key (one key for all domains) |
| `TXT _dmarc` | only if none exists; an existing `p=reject` policy stays |
| `SRV _submissions/_submission/_imaps` | mailbox domains only (RFC 6186) |
| `CNAME autoconfig/autodiscover/mta-sts` → tunnel | with a tunnel; ingress rules are added to the tunnel, the catch-all stays |
| `TXT _mta-sts` | with a tunnel and `ALIASD_MTA_STS_MODE` ≠ none |

Globally, `A`/`AAAA` for the MX hostname are set from `ALIASD_PUBLIC_IPV4/6` (not proxied), plus
the TLSA record with `ALIASD_DANE`. Foreign records (verifications, other TXT) are left alone.
Everything aliasd creates carries the comment "managed by aliasd".

Show the plan without changes: `aliasd dns`. Apply: `aliasd dns --apply`. In the UI: Domains →
"DNS-Plan anzeigen".

**Still manual:** the **PTR record** of the server IP at Hetzner (pointing to `ALIASD_HOSTNAME`);
without it, many providers put your outgoing mail into spam.

### Certificate

Let's Encrypt via DNS-01 with the same token, for `ALIASD_HOSTNAME` + `ALIASD_MAIL_HOSTNAMES`. No
port 80 needed. First issuance on container start, renewal by the worker; Postfix and Dovecot are
reloaded afterwards. Until the first issuance a self-signed certificate is used. For testing set
`ALIASD_ACME_STAGING=true` (separate rate limit). Renewals use `--reuse-key`: the key stays the
same, so the TLSA record stays valid.

### DNSSEC and inbound DANE

Inbound DANE tells other mail servers via DNS which certificate your MX has. Servers that check
DANE then deliver only encrypted and only to that key – an attacker can neither strip STARTTLS
nor present a fake certificate. It requires a DNSSEC-signed zone.

1. `ALIASD_DNSSEC=true`, restart the container. aliasd enables DNSSEC at Cloudflare for every
   managed zone; `aliasd dns` shows the **DS record** per zone.
2. Enter the DS record at your registrar (not needed if Cloudflare is the registrar). Wait until
   `aliasd dns` shows no hint any more, or `aliasd doctor` reports DNSSEC "active".
3. `ALIASD_DANE=true`, restart the container. As soon as a Let's Encrypt certificate exists,
   aliasd publishes `_25._tcp.<ALIASD_HOSTNAME> TLSA 3 1 1 <sha256 of the key>` and keeps it current.

Never the other way round: a TLSA record that does not match the certificate makes your server
unreachable for DANE senders. That is also why there is no TLSA record for the temporary
self-signed certificate. External check: `https://dane.sys4.de/smtp/<domain>`.

### Cloudflare Access (optional)

With `ALIASD_AUTH_MODE=local`, Access is not needed. If you put it in front anyway (e.g. with a
one-time code by e-mail as an extra hurdle): do **not** put the hostnames `autoconfig.*`,
`autodiscover.*` and `mta-sts.*` behind Access – mail clients and other mail servers must reach
them without login. The Access application only covers the UI hostname (plus the bypass rule for
`/api/*`).

## Self-test: `aliasd doctor`

```
dc exec aliasd aliasd doctor            # everything
dc exec aliasd aliasd doctor --offline  # without DNS, blocklists, Cloudflare
```

Checks configuration (secret, DKIM path, leftovers such as `RELAY_HOST`, `MX_BIND_IP` vs.
`PUBLIC_IPV4`), database (schema revision, admins without a second factor, full-access API keys),
services and mail queue (with the most common reason), outbound network (HTTPS and port 25 reachable, source IP of the containers = `ALIASD_PUBLIC_IPV4`), encryption (mail key, plaintext mail left,
validating resolver for DANE), certificate (issuer, lifetime, hostnames), DNS per domain (A, PTR,
MX, SPF, DKIM against the actual key, DMARC, TLSA, DNSSEC), blocklists through the local resolver
and Cloudflare (token, zones, DNSSEC, tunnel). Every warning and error comes with a hint (in
German). Exit code 1 on errors, so it also works as a cron job or monitoring check.

## Moving from Stalwart

Prerequisite: aliasd runs on **its own IP** (`MX_BIND_IP`) next to Stalwart, or on another server.

```bash
C="docker compose -f docker-compose.allinone.yml exec aliasd aliasd"

# 1. Take over accounts + domains (domains arrive with automatic DNS OFF)
$C import-stalwart --url https://mail.old-server.example --owner you@your-login.example            # dry run
$C import-stalwart --url https://mail.old-server.example --owner you@your-login.example --apply

# 2. Copy mail (repeatable; the second run only copies what is new)
#    file lines: account,password_on_stalwart[,stalwart_login]
$C migrate-mail --host mail.old-server.example --csv /data/stalwart-accounts.csv
#    or with a Stalwart master user instead of individual passwords:
#    $C migrate-mail --host … --account toddi@… --master-user master --source-password <secret>

# 3. Create app passwords in the UI, point clients at the new server for testing
#    (e.g. via ALIASD_MAIL_HOSTNAMES=mail2.… or the MX hostname directly)

# 4. Switch over: in the UI enable "DNS automatisch" per domain → MX points to aliasd
#    (or: aliasd dns shows the plan, aliasd dns --apply)

# 5. A few hours later (MX TTL) copy mail one last time, switch Stalwart off
$C migrate-mail --host mail.old-server.example --csv /data/stalwart-accounts.csv
rm data/aliasd/stalwart-accounts.csv
```

Stalwart's API generations are detected automatically (legacy `/api/domain`, principals in
v0.11+, JMAP management API). Not migrated: passwords (clients get app passwords), Sieve filters,
mailing lists/groups and Stalwart's DKIM key (aliasd publishes its own via DNS). With
`ALIASD_MAIL_CRYPT=true`, migrated mail is stored encrypted right away.

## Backups

Everything important is in `data/` (mailboxes in `data/aliasd/vmail`, keys, certificates) and in
the database, e.g. `docker compose exec db pg_dump -U aliasd aliasd | age …` plus `data/aliasd`.
With mail_crypt, back up `data/aliasd/mail-crypt/` **separately** from the mailboxes – a backup
that contains both is only as safe as an unencrypted one.

## Deliberately not included

- Webmail (can run as a separate container against IMAP/submission)
- Spam learning from the Junk folder (imapsieve → `rspamc learn_spam`), an obvious extension
- ManageSieve (editing filters from the client), POP3, JMAP, CalDAV/CardDAV
- TLS-RPT and DMARC report processing
