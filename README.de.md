[English](README.md) · **Deutsch**

<img src="docs/assets/icon-512.png" alt="" width="96" align="right">

# aliasd

Selbst gehosteter E-Mail-Alias-Dienst für Postfix – Ersatz für SimpleLogin und,
als All-in-one-Image, auch für Stalwart (Postfächer, IMAP, Spamfilter, DNS + Zertifikate über Cloudflare).

- **Weiterleiten + Antworten** über Reverse-Aliase (Postfach bleibt verborgen)
- **PGP/MIME**-Verschlüsselung pro Postfach
- **Web-UI** (FastAPI + HTMX) und **REST-API**
- **Bitwarden**-Generator: addy.io- und SimpleLogin-kompatible Endpunkte
- **Login** lokal mit Benutzern und Passwort plus optionaler 2FA (TOTP), alternativ Cloudflare Access oder OIDC (z. B. Entra ID)
- **Import aus SimpleLogin** inkl. bestehender Reverse-Aliase und API-Keys
- DKIM-Signatur, DKIM-Prüfung gegen gefälschte Antworten, kein Backscatter
- **Mailserver** (All-in-one): Konten mit IMAP/Submission, App-Passwörter, Quota, rspamd,
  Junk per Sieve, Autoconfig/Autodiscover/Apple-Profil, MTA-STS
- **Cloudflare**: DNS vollautomatisch (MX, SPF, DKIM, DMARC, SRV, Tunnel-Hostnamen),
  Let's Encrypt per DNS-01 · **Import aus Stalwart** inkl. Mails

Konzept: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Umstieg SimpleLogin: [docs/MIGRATION.md](docs/MIGRATION.md) · Mailserver/Stalwart/Cloudflare: [docs/MAILSERVER.md](docs/MAILSERVER.md)

## Schnellstart

```bash
cp .env.example .env && $EDITOR .env
mkdir -p secrets && openssl genrsa -out secrets/dkim.key 2048   # oder SL-Key hierhin kopieren
sudo chown 10001 secrets/dkim.key && chmod 400 secrets/dkim.key  # Container-User
docker compose up -d db && docker compose run --rm migrate
docker compose run --rm web aliasd dkim-dns                       # TXT-Record für DNS

docker compose run --rm web aliasd add-domain alias.example.com
docker compose run --rm web aliasd add-domain example.com --reply-only   # = ALIASD_REPLY_DOMAIN
docker compose run --rm web aliasd add-user du@example.com --admin   # gibt ein Startpasswort aus
docker compose up -d web smtp
```

Postfix: `postfix/main.cf.snippet`, `postfix/master.cf.snippet` und die drei
`postfix/*.cf`-Lookups (Details in MIGRATION.md).

DNS je Alias-Domain: MX auf den Server, `v=spf1 mx -all`, DKIM-TXT
(`aliasd dkim-dns`), DMARC.

## All-in-one-Image (kompletter Mailserver)

Ein Container mit Postfix, Dovecot, rspamd, aliasd-Handler, Web-UI und Worker, daneben PostgreSQL
und Redis (Details: [docs/MAILSERVER.md](docs/MAILSERVER.md)):

```bash
cp .env.example .env && $EDITOR .env      # ALIASD_HOSTNAME, POSTGRES_PASSWORD, Login …
docker compose -f docker-compose.allinone.yml up -d --build
docker compose -f docker-compose.allinone.yml logs aliasd | grep -A1 "DKIM DNS"   # TXT-Record
docker compose -f docker-compose.allinone.yml exec aliasd aliasd add-domain example.com --mail
docker compose -f docker-compose.allinone.yml exec aliasd aliasd dns            # Plan
```

Beim Start passiert automatisch: warten auf die DB, Tabellen anlegen, Let's-Encrypt-Zertifikat
holen (wenn Cloudflare-Token + ACME-Mail gesetzt sind, sonst selbstsigniert), Postfix/Dovecot/rspamd
aus `.env` konfigurieren (`aliasd mail-config`), DKIM-Key erzeugen. Alle Prozesse laufen unter
supervisord, alle Logs gehen nach `docker logs`.

Volumes: `data/aliasd` (**Postfächer**, DKIM-Key, TLS, Let's Encrypt), `data/spool` (Postfix-Queue),
`data/postgres`, `data/redis`. Die Mail-Ports müssen auf der veröffentlichten IP frei sein (Host-Postfix/Stalwart
stoppen oder `MX_BIND_IP` auf eine eigene IP setzen). Port 25 geht **nicht** über Cloudflare Tunnel –
der MX braucht eine öffentliche IP. Ist ausgehend Port 25 gesperrt: `POSTFIX_RELAYHOST`.

SimpleLogin-Import im Container:
`docker compose -f docker-compose.allinone.yml exec aliasd aliasd import-simplelogin --dsn … --alias-domain …`
(DKIM-Key von SL nach `data/aliasd/dkim.key` kopieren, bevor der Container zum ersten Mal startet.)

## CLI

```
aliasd init-db | add-domain | add-user | set-password | add-mailbox | api-key
aliasd dkim-dns [--generate]
aliasd import-simplelogin --dsn … --alias-domain … [--apply]
aliasd add-account | app-password | dns [--apply] | cert | worker
aliasd import-stalwart | migrate-mail
aliasd doctor [--offline]          # Selbsttest mit Hinweisen
aliasd mail-config | wait-db
aliasd serve-web | serve-smtp
```

## Bitwarden

Generator → Benutzername → *Weitergeleiteter E-Mail-Alias*:

- **addy.io**: Server-URL `https://alias.example.com`, API-Key aus der UI (Recht „Bitwarden – nur anlegen“), Domain = Alias-Domain
- **SimpleLogin**: Server-URL `https://alias.example.com`, API-Key (importierte SL-Keys funktionieren weiter)

Bei Cloudflare Access: Bypass-Policy für `/api/*`.

## Entwicklung

Schemaänderungen laufen über Alembic. `aliasd init-db` (bei jedem Containerstart) bringt die
Datenbank auf den neuesten Stand und übernimmt auch Datenbanken aus Builds vor den Migrationen.
Neue Migration nach einer Modelländerung:

```bash
ALIASD_DATABASE_URL=sqlite:////tmp/dev.db python - <<'PY'
from alembic import command
from aliasd.db import _alembic_config
cfg = _alembic_config(); cfg.set_main_option("script_location", "src/aliasd/migrations")
command.upgrade(cfg, "head"); command.revision(cfg, message="beschreibung", autogenerate=True)
PY
```

`tests/test_migrations.py` schlägt fehl, wenn Modelle und Migrationen auseinanderlaufen.

```bash
pip install -e '.[dev]'
pytest                                   # SQLite
ALIASD_DATABASE_URL=postgresql+psycopg://… pytest   # gegen PostgreSQL
```

Mailserver-Gesamttest gegen einen laufenden Stack: `python tests/e2e_mailstack.py <konto> <app-passwort>`.

Die Tests decken Forward/Reply-Umschreiben, Spoofing-Abwehr, PGP, DKIM,
Bounces/Loops, API (Bitwarden-Flows, CORS), UI inkl. CSRF, Cloudflare-Access-JWT
und den SimpleLogin-Import ab.
