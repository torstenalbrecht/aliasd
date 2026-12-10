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

## CLI

```
aliasd init-db | add-domain | add-user | add-mailbox | api-key
aliasd dkim-dns [--generate]
aliasd import-simplelogin --dsn … --alias-domain … [--apply]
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
