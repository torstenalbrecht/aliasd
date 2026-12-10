# aliasd

Selbst gehosteter E-Mail-Alias-Dienst für Postfix – schlanker Ersatz für SimpleLogin.

- **Weiterleiten + Antworten** über Reverse-Aliase (Postfach bleibt verborgen)
- **PGP/MIME**-Verschlüsselung pro Postfach
- **Web-UI** (FastAPI + HTMX) und **REST-API**
- **Bitwarden**-Generator: addy.io- und SimpleLogin-kompatible Endpunkte
- **Login** über Cloudflare Access (z. B. mit Entra ID als IdP) oder direkt per OIDC/Entra ID
- **Import aus SimpleLogin** inkl. bestehender Reverse-Aliase und API-Keys
- DKIM-Signatur, DKIM-Prüfung gegen gefälschte Antworten, kein Backscatter

Konzept: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Umstieg: [docs/MIGRATION.md](docs/MIGRATION.md)

## Schnellstart

```bash
cp .env.example .env && $EDITOR .env
mkdir -p secrets && openssl genrsa -out secrets/dkim.key 2048   # oder SL-Key hierhin kopieren
sudo chown 10001 secrets/dkim.key && chmod 400 secrets/dkim.key  # Container-User
docker compose up -d db && docker compose run --rm migrate
docker compose run --rm web aliasd dkim-dns                       # TXT-Record für DNS

docker compose run --rm web aliasd add-domain alias.example.com
docker compose run --rm web aliasd add-domain example.com --reply-only   # = ALIASD_REPLY_DOMAIN
docker compose run --rm web aliasd add-user du@example.com --admin
docker compose up -d web smtp
```

Postfix: `postfix/main.cf.snippet`, `postfix/master.cf.snippet` und die drei
`postfix/*.cf`-Lookups (Details in MIGRATION.md).

DNS je Alias-Domain: MX auf den Server, `v=spf1 mx -all`, DKIM-TXT
(`aliasd dkim-dns`), DMARC.

## All-in-one-Image (Postfix im Container)

Ein Container mit Postfix (MX, Port 25), aliasd-Handler und Web-UI, daneben PostgreSQL:

```bash
cp .env.example .env && $EDITOR .env      # ALIASD_HOSTNAME, POSTGRES_PASSWORD, Login …
docker compose -f docker-compose.allinone.yml up -d --build
docker compose -f docker-compose.allinone.yml logs aliasd | grep -A1 "DKIM DNS"   # TXT-Record
docker compose -f docker-compose.allinone.yml exec aliasd aliasd add-domain alias.example.com
```

Beim Start passiert automatisch: warten auf die DB, Tabellen anlegen, Postfix-Konfiguration
aus `.env` erzeugen (`aliasd postfix-config`), DKIM-Key und – falls kein Zertifikat in
`data/aliasd/tls/` liegt – ein selbstsigniertes STARTTLS-Zertifikat erzeugen.
Postfix, Handler und Web laufen unter supervisord, alle Logs gehen nach `docker logs`.

Volumes: `data/aliasd` (DKIM-Key, TLS), `data/spool` (Postfix-Queue – überlebt Neustarts),
`data/postgres`. Port 25 muss auf der veröffentlichten IP frei sein (Host-Postfix stoppen
oder `MX_BIND_IP` auf eine eigene IP setzen). Port 25 geht **nicht** über Cloudflare Tunnel –
der MX braucht eine öffentliche IP. Ist ausgehend Port 25 gesperrt: `POSTFIX_RELAYHOST`.

SimpleLogin-Import im Container:
`docker compose -f docker-compose.allinone.yml exec aliasd aliasd import-simplelogin --dsn … --alias-domain …`
(DKIM-Key von SL nach `data/aliasd/dkim.key` kopieren, bevor der Container zum ersten Mal startet.)

## CLI

```
aliasd init-db | add-domain | add-user | add-mailbox | api-key
aliasd dkim-dns [--generate]
aliasd import-simplelogin --dsn … --alias-domain … [--apply]
aliasd postfix-config | wait-db
aliasd serve-web | serve-smtp
```

## Bitwarden

Generator → Benutzername → *Weitergeleiteter E-Mail-Alias*:

- **addy.io**: Server-URL `https://alias.example.com`, API-Key aus der UI, Domain = Alias-Domain
- **SimpleLogin**: Server-URL `https://alias.example.com`, API-Key (importierte SL-Keys funktionieren weiter)

Bei Cloudflare Access: Bypass-Policy für `/api/*`.

## Entwicklung

```bash
pip install -e '.[dev]'
pytest                                   # SQLite
ALIASD_DATABASE_URL=postgresql+psycopg://… pytest   # gegen PostgreSQL
```

Die Tests decken Forward/Reply-Umschreiben, Spoofing-Abwehr, PGP, DKIM,
Bounces/Loops, API (Bitwarden-Flows, CORS), UI inkl. CSRF, Cloudflare-Access-JWT
und den SimpleLogin-Import ab.
