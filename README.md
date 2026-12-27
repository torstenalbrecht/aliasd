<img src="docs/assets/icon-512.png" alt="" width="96" align="right">

# aliasd

Self-hosted e-mail alias service for Postfix – a replacement for SimpleLogin and,
as an all-in-one image, for Stalwart as well (mailboxes, IMAP, spam filter, DNS and certificates via Cloudflare).

- **Forward + reply** through reverse aliases (your real mailbox stays hidden)
- **PGP/MIME** encryption per mailbox
- **Web UI** in English and German (FastAPI + HTMX) and **REST API**
- **Bitwarden** generator: addy.io- and SimpleLogin-compatible endpoints
- **Browser extension** for Firefox and Chrome: one click creates an alias for the current site and fills it in ([docs/EXTENSION.md](docs/EXTENSION.md))
- **Login** with local users: password plus TOTP or **passkeys**; alternatively Cloudflare Access or OIDC (e.g. Entra ID)
- **Scoped API keys** with expiry (e.g. "create only" for the password manager)
- **Import from SimpleLogin** including existing reverse aliases and API keys
- DKIM signing, DKIM verification against forged replies, no backscatter
- **Mail server** (all-in-one): accounts with IMAP/submission, app passwords, quota, rspamd,
  junk via Sieve, autoconfig/autodiscover/Apple profile, MTA-STS, per-login send limit
- **Encryption**: mail at rest (Dovecot mail_crypt), DANE inbound (TLSA) and outbound, DNSSEC
- **Cloudflare**: fully automatic DNS (MX, SPF, DKIM, DMARC, SRV, TLSA, tunnel hostnames),
  Let's Encrypt via DNS-01 · **Import from Stalwart** including mail
- **`aliasd doctor`**: one command that checks the whole setup and says what to fix

Design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Moving from SimpleLogin: [docs/MIGRATION.md](docs/MIGRATION.md) · Mail server / Stalwart / Cloudflare: [docs/MAILSERVER.md](docs/MAILSERVER.md)

## Quick start (alias service next to an existing Postfix)

```bash
cp .env.example .env && $EDITOR .env
mkdir -p secrets && openssl genrsa -out secrets/dkim.key 2048   # or copy SimpleLogin's key here
sudo chown 10001 secrets/dkim.key && chmod 400 secrets/dkim.key  # container user
docker compose up -d db && docker compose run --rm migrate
docker compose run --rm web aliasd dkim-dns                       # TXT record for DNS

docker compose run --rm web aliasd add-domain alias.example.com
docker compose run --rm web aliasd add-domain example.com --reply-only   # = ALIASD_REPLY_DOMAIN
docker compose run --rm web aliasd add-user you@example.com --admin   # prints an initial password
docker compose up -d web smtp
```

Postfix: `postfix/main.cf.snippet`, `postfix/master.cf.snippet` and the three
`postfix/*.cf` lookups (details in MIGRATION.md).

DNS per alias domain: MX pointing at the server, `v=spf1 mx -all`, DKIM TXT
(`aliasd dkim-dns`), DMARC.

## All-in-one image (complete mail server)

One container with Postfix, Dovecot, rspamd, Unbound, the aliasd handler, web UI and worker, next to
PostgreSQL and Redis (details: [docs/MAILSERVER.md](docs/MAILSERVER.md)):

```bash
cp .env.example .env && $EDITOR .env      # ALIASD_HOSTNAME, POSTGRES_PASSWORD, login …
docker compose -f docker-compose.allinone.yml up -d --build
docker compose -f docker-compose.allinone.yml logs aliasd | grep -A1 "DKIM DNS"   # TXT record
docker compose -f docker-compose.allinone.yml exec aliasd aliasd add-domain example.com --mail
docker compose -f docker-compose.allinone.yml exec aliasd aliasd dns            # plan
docker compose -f docker-compose.allinone.yml exec aliasd aliasd doctor         # self-test
```

On start-up the container waits for the database, applies migrations, obtains a Let's Encrypt
certificate (if a Cloudflare token and ACME e-mail are set, self-signed otherwise), configures
Postfix/Dovecot/rspamd/Unbound from `.env` (`aliasd mail-config`) and creates the DKIM key. All
processes run under supervisord, all logs go to `docker logs`.

Volumes: `data/aliasd` (**mailboxes**, DKIM key, mail encryption key, TLS, Let's Encrypt),
`data/spool` (Postfix queue), `data/postgres`, `data/redis`. The mail ports must be free on the
published IP (stop host Postfix/Stalwart or set `MX_BIND_IP` to an IP of its own). Port 25 does
**not** work through Cloudflare Tunnel – the MX needs a public IP. If outbound port 25 is blocked:
`POSTFIX_RELAYHOST`.

SimpleLogin import inside the container:
`docker compose -f docker-compose.allinone.yml exec aliasd aliasd import-simplelogin --dsn … --alias-domain …`
(copy SimpleLogin's DKIM key to `data/aliasd/dkim.key` before the container starts for the first time.)

## CLI

```
aliasd init-db | add-domain | remove-domain | add-user | set-password | add-mailbox
aliasd api-key <user> [--preset bitwarden|extension|read|manage|full] [--expires-days N]
aliasd dkim-dns [--generate]
aliasd import-simplelogin --dsn … --alias-domain … [--apply]
aliasd add-account | app-password | dns [--apply] | cert | worker
aliasd import-stalwart | migrate-mail
aliasd encrypt-mail [--status]     # encrypt mail stored before ALIASD_MAIL_CRYPT was enabled
aliasd doctor [--offline]          # self-test with hints
aliasd mail-config | wait-db
aliasd serve-web | serve-smtp
```

## Bitwarden

Generator → Username → *Forwarded email alias*:

- **addy.io**: server URL `https://alias.example.com`, API key from the UI (permission "Bitwarden – create only"), domain = alias domain
- **SimpleLogin**: server URL `https://alias.example.com`, API key (imported SimpleLogin keys keep working)

With Cloudflare Access in front: add a bypass policy for `/api/*`.

## Browser extension

`extension/` – Firefox and Chrome (Manifest V3). Create an API key with the permission
"Browser extension (create + read)", install the extension, enter server and key. Details,
permissions and signing for Firefox: [docs/EXTENSION.md](docs/EXTENSION.md).

## Development

Schema changes go through Alembic. `aliasd init-db` (run on every container start) brings the
database to the latest revision and also adopts databases created by builds before migrations
existed. New migration after a model change:

```bash
ALIASD_DATABASE_URL=sqlite:////tmp/dev.db python - <<'PY'
from alembic import command
from aliasd.db import _alembic_config
cfg = _alembic_config(); cfg.set_main_option("script_location", "src/aliasd/migrations")
command.upgrade(cfg, "head"); command.revision(cfg, message="description", autogenerate=True)
PY
```

`tests/test_migrations.py` fails when models and migrations drift apart.

```bash
pip install -e '.[dev]'
pytest                                   # SQLite
ALIASD_DATABASE_URL=postgresql+psycopg://… pytest   # against PostgreSQL
```

Extension unit tests: `node --test extension/tests/*.test.mjs`.

End-to-end mail server test against a running stack: `python tests/e2e_mailstack.py <account> <app-password>`.

The tests cover forward/reply rewriting, spoofing protection, PGP, DKIM, bounces/loops, the API
(Bitwarden flows, CORS, scopes), the UI including CSRF and security headers, passkeys (software
authenticator), Cloudflare Access JWT, Cloudflare DNS/DNSSEC/TLSA reconciliation, mail encryption,
`aliasd doctor` and the SimpleLogin and Stalwart imports.

The web UI speaks English and German (browser language, switchable in the navigation,
fixed with `ALIASD_UI_LANGUAGE`); CLI output and `aliasd doctor` are in English.
UI texts are German source strings in `_()`; translations live in `src/aliasd/catalog_en.py`,
and `tests/test_i18n.py` fails if one is missing.
