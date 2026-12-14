# Moving from SimpleLogin to aliasd

Goal: no DNS changes and no broken aliases or running conversations (reverse aliases). Postfix
stays; only the target of the pgsql lookups and of the transport changes.

(For replacing Stalwart as well, see [MAILSERVER.md](MAILSERVER.md#moving-from-stalwart).)

## 0. Before you start

- Back up the SimpleLogin database: `pg_dump simplelogin > sl-$(date +%F).sql`
- Back up the Postfix configuration: `cp -a /etc/postfix /etc/postfix.sl-backup`
- Note SimpleLogin's values: `EMAIL_DOMAIN`, `OTHER_ALIAS_DOMAINS`, `DKIM_PRIVATE_KEY_PATH`,
  the DKIM selector (usually `dkim`)

## 1. Set up aliasd (in parallel, SimpleLogin keeps running)

```bash
git clone … aliasd && cd aliasd
cp .env.example .env            # set values, see below
mkdir -p secrets && cp /path/to/simplelogin/dkim.key secrets/dkim.key
docker compose up -d db && docker compose run --rm migrate
```

Important `.env` values:

| Variable | Value |
|---|---|
| `ALIASD_REPLY_DOMAIN` | = SimpleLogin's `EMAIL_DOMAIN` (the existing reverse aliases live there) |
| `ALIASD_DKIM_SELECTOR` | = SimpleLogin's selector → DNS stays valid |
| `ALIASD_HOSTNAME` | hostname of the MX, e.g. `mx01.…` |
| `ALIASD_AUTH_MODE` | `local` (default), `cloudflare` or `oidc` |

## 2. Import (dry run first)

```bash
docker compose run --rm web aliasd import-simplelogin \
  --dsn 'postgresql+psycopg://USER:PW@host.docker.internal:5432/simplelogin' \
  --alias-domain sl-email-domain.tld --alias-domain another-domain.tld
# check the output, then:
docker compose run --rm web aliasd import-simplelogin --dsn '…' --alias-domain … --apply
```

Imported: users, mailboxes (including PGP key and verification status), aliases with additional
mailboxes, contacts **with their existing reverse aliases** (including old formats like
`name_at_domain_xyz@…`), blocks, verified custom domains, deleted aliases (as tombstones) and API
keys (Bitwarden keeps working; imported keys get "create + read"). Domains of the reverse aliases
are created as reply domains automatically. The import is idempotent – run it again with
`--apply` right before switching over to pick up aliases created in SimpleLogin meanwhile.

The schema is checked first; if columns are missing (different SimpleLogin version), the import
stops with a clear message.

## 3. Prepare Postfix

```bash
mkdir -p /etc/postfix/aliasd
cp postfix/*.cf /etc/postfix/aliasd/     # fill in the password and, if needed, port 5433
chmod 640 /etc/postfix/aliasd/*.cf && chgrp postfix /etc/postfix/aliasd/*.cf
# test the lookups before switching anything:
postmap -q your-domain.tld pgsql:/etc/postfix/aliasd/transport-maps.cf
postmap -q an-alias@your-domain.tld pgsql:/etc/postfix/aliasd/relay-recipients.cf
```

Append `master.cf.snippet` (transport `aliasd` + reinjection port 10025 on the Docker bridge).
Use `hosts = 127.0.0.1` rather than `localhost` – there is no `/etc/hosts` in the Postfix chroot.

## 4. Switch over (a few seconds of downtime)

```bash
cd /path/to/simplelogin && docker compose stop email-handler   # frees port 20381
cd /path/to/aliasd && docker compose run --rm web aliasd import-simplelogin --dsn '…' --alias-domain … --apply
docker compose up -d web smtp
# main.cf: relay_domains / transport_maps → /etc/postfix/aliasd/*.cf,
#          add relay_recipient_maps + aliasd_destination_recipient_limit = 1
postfix check && postfix reload
```

Mail arriving in the meantime stays in the Postfix queue (4xx) and is delivered automatically.

## 5. Test

```bash
swaks --to an-alias@your-domain.tld --from test@external.tld --server localhost
# → arrives in the mailbox, From = ra+…@REPLY_DOMAIN
# reply from the mailbox → the recipient gets mail from the alias
tail -f /var/log/mail.log ; docker compose logs -f smtp
```

Check the log in the UI under "Protokoll" (forward / reply / refused). Reply refused? → the
mailbox sender must be verified and sign with DKIM.

## 6. Cloudflare

- Tunnel: `alias.your-domain.tld → http://localhost:8000`
- Optional Access application for the hostname (not needed with `ALIASD_AUTH_MODE=local`)
- If Access is used: a second policy **Bypass** for path `/api/*` (Bitwarden), AUD tag in
  `ALIASD_CF_ACCESS_AUD` when `ALIASD_AUTH_MODE=cloudflare`

## Way back

Restore the Postfix configuration from `/etc/postfix.sl-backup`, stop aliasd `smtp`, start the
SimpleLogin email handler, `postfix reload`. The SimpleLogin database was never modified. Aliases
created in aliasd after the switch are missing in SimpleLogin then.

## Clean-up (after a few weeks)

Remove the SimpleLogin containers (webapp, job-runner, email-handler) and its database.
