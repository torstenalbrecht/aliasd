# Umstieg SimpleLogin → aliasd

Ziel: ohne DNS-Umbau und ohne dass bestehende Aliase oder laufende
Konversationen (Reverse-Aliase) kaputtgehen. Postfix bleibt, nur das Ziel
der pgsql-Lookups und des Transports wechselt.

## 0. Vorher

- Backup der SL-Datenbank: `pg_dump simplelogin > sl-$(date +%F).sql`
- Postfix-Konfiguration sichern: `cp -a /etc/postfix /etc/postfix.sl-backup`
- SL-Werte notieren: `EMAIL_DOMAIN`, `OTHER_ALIAS_DOMAINS`, `DKIM_PRIVATE_KEY_PATH`,
  DKIM-Selector (meist `dkim`)

## 1. aliasd aufsetzen (parallel, SL läuft weiter)

```bash
git clone … aliasd && cd aliasd
cp .env.example .env            # Werte setzen, siehe unten
mkdir -p secrets && cp /pfad/zu/simplelogin/dkim.key secrets/dkim.key
docker compose up -d db && docker compose run --rm migrate
```

Wichtige `.env`-Werte:

| Variable | Wert |
|---|---|
| `ALIASD_REPLY_DOMAIN` | = SL `EMAIL_DOMAIN` (dort liegen die bestehenden Reverse-Aliase) |
| `ALIASD_DKIM_SELECTOR` | = SL-Selector → DNS bleibt gültig |
| `ALIASD_HOSTNAME` | Hostname des MX, z. B. `mx01.…` |
| `ALIASD_AUTH_MODE` | `cloudflare` (Entra als IdP in Access) oder `oidc` |

## 2. Import (erst Probelauf)

```bash
docker compose run --rm web aliasd import-simplelogin \
  --dsn 'postgresql+psycopg://USER:PW@host.docker.internal:5432/simplelogin' \
  --alias-domain sl-email-domain.tld --alias-domain weitere-domain.tld
# Ausgabe prüfen, dann:
docker compose run --rm web aliasd import-simplelogin --dsn '…' --alias-domain … --apply
```

Übernommen werden: Benutzer, Postfächer (inkl. PGP-Key und Verifikationsstatus),
Aliase inkl. Zusatz-Postfächer, Kontakte **mit ihren bestehenden Reverse-Aliasen**
(auch alte Formate wie `name_at_domain_xyz@…`), Sperren, verifizierte Custom-Domains,
gelöschte Aliase (als Grabsteine) und API-Keys (Bitwarden funktioniert weiter).
Domains der Reverse-Aliase werden automatisch als Reply-Domains angelegt.
Der Import ist idempotent – kurz vor dem Umschalten einfach nochmal mit `--apply`
laufen lassen, um zwischenzeitlich in SL angelegte Aliase mitzunehmen.

Das Schema wird vorab geprüft; fehlen Spalten (andere SL-Version), bricht der
Import mit einer klaren Meldung ab.

## 3. Postfix vorbereiten

```bash
mkdir -p /etc/postfix/aliasd
cp postfix/*.cf /etc/postfix/aliasd/     # Passwort + ggf. Port 5433 eintragen
chmod 640 /etc/postfix/aliasd/*.cf && chgrp postfix /etc/postfix/aliasd/*.cf
# Lookups testen, bevor irgendwas umgeschaltet wird:
postmap -q deine-domain.tld pgsql:/etc/postfix/aliasd/transport-maps.cf
postmap -q ein-alias@deine-domain.tld pgsql:/etc/postfix/aliasd/relay-recipients.cf
```

`master.cf.snippet` anhängen (Transport `aliasd` + Reinjection-Port 10025 auf der
Docker-Bridge). `hosts = 127.0.0.1` statt `localhost` – im Postfix-Chroot gibt es
kein `/etc/hosts`.

## 4. Umschalten (wenige Sekunden Downtime)

```bash
cd /pfad/zu/simplelogin && docker compose stop email-handler   # Port 20381 frei
cd /pfad/zu/aliasd && docker compose run --rm web aliasd import-simplelogin --dsn '…' --alias-domain … --apply
docker compose up -d web smtp
# main.cf: relay_domains / transport_maps auf /etc/postfix/aliasd/*.cf,
#          relay_recipient_maps + aliasd_destination_recipient_limit = 1 ergänzen
postfix check && postfix reload
```

Mail, die währenddessen ankommt, bleibt in der Postfix-Queue (4xx) und wird
automatisch nachgeliefert.

## 5. Testen

```bash
swaks --to ein-alias@deine-domain.tld --from test@extern.tld --server localhost
# → kommt im Postfach an, From = ra+…@REPLY_DOMAIN
# Aus dem Postfach antworten → beim Empfänger kommt Mail vom Alias an
tail -f /var/log/mail.log ; docker compose logs -f smtp
```

Protokoll in der UI unter „Protokoll“ prüfen (forward / reply / refused).
Antwort abgelehnt? → Postfach-Absender muss bestätigt sein und DKIM signieren.

## 6. Cloudflare

- Tunnel: `alias.deine-domain.tld → http://localhost:8000`
- Access-Application für die Hostname, IdP Microsoft Entra ID, Policy: deine Adresse
- zweite Policy **Bypass** für Pfad `/api/*` (Bitwarden)
- AUD-Tag in `ALIASD_CF_ACCESS_AUD`

## Rückweg

Postfix-Konfiguration aus `/etc/postfix.sl-backup` zurückspielen, aliasd `smtp`
stoppen, SL-Email-Handler starten, `postfix reload`. Die SL-Datenbank wurde nie
verändert. Nach dem Umstieg in aliasd neu angelegte Aliase fehlen dann in SL.

## Aufräumen (nach ein paar Wochen)

SimpleLogin-Container (webapp, job-runner, email-handler) und dessen DB entfernen.
