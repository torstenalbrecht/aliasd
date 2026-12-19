# aliasd – design

A self-hosted alias service replacing SimpleLogin. Postfix stays the MTA; aliasd only does what
makes SimpleLogin useful: aliases, reverse aliases, header rewriting, DKIM, PGP and management.
The all-in-one image adds mailboxes, spam filtering and DNS automation on top
([MAILSERVER.md](MAILSERVER.md)).

## Components

```
                    ┌────────────── server ───────────────────────────────────────┐
 internet ──MX:25──▶│ Postfix                                                      │
                    │  relay_domains / relay_recipient_maps / transport_maps       │
                    │  (pgsql → aliasd database, read-only role)                    │
                    │        │ aliasd:[127.0.0.1]:20381  (1 recipient per delivery) │
                    │        ▼                                                      │
                    │ aliasd smtp  (aiosmtpd)                                       │
                    │  forward / reply / bounce  → DKIM signature, PGP              │
                    │        │ SMTP :10025 (reinjection, no filters)                │
                    │        ▼                                                      │
                    │ Postfix ──────────────────────────────────────▶ internet      │
                    │                                                               │
                    │ aliasd web (FastAPI + HTMX) ◀── cloudflared ◀── browser,      │
                    │   UI, REST API, Bitwarden API                   Bitwarden     │
                    │ PostgreSQL                                                    │
                    └───────────────────────────────────────────────────────────────┘
```

One image, two processes (`serve-smtp`, `serve-web`) plus the worker, one database. Postfix reads
the lookup tables directly.

## Mail flows

### 1. Inbound: contact → alias → mailbox

1. Postfix only accepts recipients from `relay_recipient_maps` (active aliases, reverse aliases,
   `bounces+…`). Unknown, deleted and disabled aliases are rejected at `RCPT TO` – no backscatter.
2. aliasd finds or creates a **contact** per (alias, sender). Every contact has a reverse alias
   `ra+<16 characters>@REPLY_DOMAIN`.
3. Rewriting:
   - `From:` → `"Shop Inc - news at shop.example" <ra+…@reply-domain>`
   - `Reply-To`, `To`/`Cc` (third parties) and `mailto:` in `List-Unsubscribe` → reverse aliases
     as well, so "reply", "reply all" and unsubscribing go through the alias
   - foreign DKIM/ARC signatures removed, `X-Aliasd-Loop` against loops
4. Optional PGP/MIME encryption (RFC 3156) per mailbox – subject and routing headers stay
   readable, body including attachments is encrypted.
5. DKIM signature with `d=REPLY_DOMAIN`, envelope sender `bounces+f<alias-id>@REPLY_DOMAIN`
   (SPF aligns, bounces end up in the log).
6. Blocked contact → silently dropped (250) and logged.

### 2. Reply: mailbox → reverse alias → contact

1. The sender (`From:`) must be a **verified mailbox of the alias owner**.
2. Anti-spoofing: valid DKIM signature aligned with the mailbox domain
   (`ALIASD_REPLY_REQUIRE_DKIM`). mailbox.org, Gmail, Stalwart etc. sign; local accounts of the
   all-in-one image are verified against the local key.
3. Violations are **dropped and logged** (250 instead of 550), because a 5xx after DATA would
   trigger a bounce to the forgeable sender.
4. Rewriting with a **header whitelist**: only From/To/Cc/Subject/Date/In-Reply-To/References/
   MIME/Content-*/User-Agent are kept. `Received`, `X-Originating-IP`, `Autocrypt`, provider
   headers etc. disappear.
   - `From:` → alias (with optional display name)
   - reverse aliases in To/Cc → real addresses
   - new `Message-ID` on the alias domain (the old one reveals the provider);
     `In-Reply-To`/`References` stay → threading works
   - in the body: reverse aliases → real address, mailbox address → alias (quoted "On … wrote"
     lines); signed/encrypted mail is left untouched
5. DKIM signature with `d=<alias domain>`, envelope sender = alias.

Several reverse aliases in To/Cc: Postfix delivers them one by one, each copy goes to "its"
contact – with identical, consistently rewritten headers.

### 3. New conversation

The UI or `POST /api/v1/aliases/{id}/contacts {"email": …}` creates a reverse alias for a new
address. Mail sent there goes out as the alias.

## Data model

| Table | Purpose |
|---|---|
| `users` | login identity: password hash (scrypt), TOTP secret, admin flag |
| `webauthn_credentials` | passkeys (public key, sign counter) |
| `domains` | accepted domains; alias domain, reply-only domain and/or mailbox domain; DNS automation state; `owner_id` NULL = shared |
| `mailboxes` | real destination mailboxes, verified by mail link, PGP key + fingerprint |
| `aliases` + `alias_mailboxes` | alias → n mailboxes, optional site/note |
| `contacts` | contact per alias, `reply_email` = reverse alias (unique) |
| `deleted_aliases` | tombstones: deleted addresses are never handed out again |
| `accounts`, `account_addresses`, `app_passwords` | hosted mailboxes (all-in-one), extra addresses, per-device passwords (SHA-256) |
| `api_keys` | SHA-256 hash only, scopes, optional expiry |
| `email_log` | forward / reply / blocked / refused / bounce / error |

Schema changes are Alembic migrations (`src/aliasd/migrations`), applied by `aliasd init-db`.

## Login

| Mode | How | When |
|---|---|---|
| `local` (default) | users and passwords in aliasd (scrypt), TOTP or passkeys (WebAuthn with user verification), admins must have a second factor, lockout after 5 failures per account / 20 per IP in 15 min, sessions end on password change | no external service needed |
| `cloudflare` | Cloudflare Access in front of the tunnel, aliasd verifies the `Cf-Access-Jwt-Assertion` JWT (JWKS + AUD + issuer). Entra ID can be the IdP in Access. | tunnel as the only ingress |
| `oidc` | direct OIDC login, e.g. Entra ID (authorization code flow) | without Cloudflare Access |
| `dev` | fixed user | local development only |

Users are created via CLI (`aliasd add-user`), in the UI under "Benutzer" (admins, with an
initial password), by import, or – with `cloudflare`/`oidc` – automatically on first login if
the address is in `ALIASD_ALLOWED_EMAILS`. `local` and Cloudflare Access can be combined (Access
with one-time code as an extra hurdle, aliasd login behind it). Admins via `ALIASD_ADMIN_EMAILS`
or `aliasd add-user --admin`.

UI requests are CSRF-protected (HTMX header or form field). Pages are served with a strict CSP
(no inline scripts, all assets local) and the usual security headers.

## API

Authentication by API key: `Authorization: Bearer …`, `Authentication: …` (SimpleLogin style) or
`X-Api-Key`. CORS is open for `*` (header auth, no cookies) – required by the Bitwarden web vault
and browser extensions. Keys carry scopes (`aliases:create`, `aliases:read`, `aliases:write`,
`contacts`, `full`) and an optional expiry date.

| Endpoint | compatible with | scope |
|---|---|---|
| `POST /api/v1/aliases {domain, description, local_part?}` | addy.io → Bitwarden forwarder "addy.io" | create |
| `GET /api/v1/aliases[/{id}]`, `/api/v1/active-aliases`, `/api/v1/domain-options` | addy.io | read |
| `PATCH/DELETE /api/v1/aliases/{id}` | addy.io | write |
| `GET/POST /api/v1/aliases/{id}/contacts` | own extension | contacts |
| `POST /api/alias/random/new?hostname=… {note}` | SimpleLogin → Bitwarden forwarder "SimpleLogin" | create |
| `GET /api/user_info` | SimpleLogin | any |
| `GET /api/v1/aliases?site=…`, `?filter[search]=…` | own (browser extension) / addy.io | read |

OpenAPI docs at `/api/docs`. **1Password** offers no configurable alias services (only Fastmail
Masked Email) – create aliases there via UI/CLI/API.

Cloudflare Access: add a **bypass policy** for `/api/*`, otherwise Bitwarden requests do not get
through (the keys protect the API).

## Security decisions

- Recipient check in Postfix instead of the handler → no bounces to strangers.
- Replies only from verified mailboxes **with** aligned DKIM.
- A destination mailbox must not be on one of our own alias domains (loops), plus a loop header counter.
- Deleted aliases are never handed out again (including those imported from SimpleLogin).
- API keys and app passwords stored as hashes only; SimpleLogin keys are imported as hashes.
- Reinjection port only on loopback/Docker bridge, without content filters.
- Postfix and Dovecot use a read-only database role without access to users or keys.

## Deliberately not (yet) included

- Notification e-mails for refused replies/bounces (log only)
- Catch-all / alias on the fly, subdomain aliases
- SimpleLogin browser extension/app API (only the part used by Bitwarden)
- Statistics, per-user quotas for aliases
