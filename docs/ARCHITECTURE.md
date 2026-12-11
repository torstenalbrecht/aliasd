# aliasd – Konzept

Eigener Alias-Dienst als Ersatz für SimpleLogin. Postfix bleibt MTA, aliasd
übernimmt nur, was SimpleLogin wirklich ausmacht: Aliase, Reverse-Aliase,
Header-Umschreiben, DKIM, PGP und Verwaltung.

## Komponenten

```
                    ┌────────────── Server "sl" ──────────────────────────────┐
 Internet ──MX:25──▶│ Postfix                                                  │
                    │  relay_domains / relay_recipient_maps / transport_maps   │
                    │  (pgsql → aliasd-DB)                                      │
                    │        │ aliasd:[127.0.0.1]:20381  (1 Empfänger/Zustellung)│
                    │        ▼                                                  │
                    │ aliasd smtp  (aiosmtpd)                                   │
                    │  Forward / Reply / Bounce  → DKIM-Signatur, PGP           │
                    │        │ SMTP 172.17.0.1:10025 (Reinjection, ohne Filter) │
                    │        ▼                                                  │
                    │ Postfix ──────────────────────────────────▶ Internet      │
                    │                                                           │
                    │ aliasd web (FastAPI + HTMX) ◀── cloudflared ◀── Browser,  │
                    │   UI, REST-API, Bitwarden-API               Bitwarden     │
                    │ PostgreSQL                                                │
                    └───────────────────────────────────────────────────────────┘
```

Ein Image, zwei Prozesse (`serve-smtp`, `serve-web`), eine Datenbank.
Postfix liest drei Tabellen direkt (`domains`, `aliases`, `contacts`).

## Mailflüsse

### 1. Eingehend: Kontakt → Alias → Postfach

1. Postfix akzeptiert nur Empfänger aus `relay_recipient_maps`
   (aktive Aliase, Reverse-Aliase, `bounces+…`). Unbekannte, gelöschte und
   deaktivierte Aliase werden bei `RCPT TO` abgewiesen – kein Backscatter.
2. aliasd sucht/legt einen **Kontakt** pro (Alias, Absender) an. Jeder Kontakt
   hat einen Reverse-Alias `ra+<16 Zeichen>@REPLY_DOMAIN`.
3. Umschreiben:
   - `From:` → `"Shop Inc - news at shop.example" <ra+…@reply-domain>`
   - `Reply-To`, `To`/`Cc` (Dritte) und `mailto:` in `List-Unsubscribe` → ebenfalls
     Reverse-Aliase, damit „Antworten“, „Allen antworten“ und Abmelden über
     den Alias laufen
   - fremde DKIM/ARC-Signaturen entfernt, `X-Aliasd-Loop` gegen Schleifen
4. Optional PGP/MIME-Verschlüsselung (RFC 3156) pro Postfach – Betreff und
   Routing-Header bleiben lesbar, Body inkl. Anhängen verschlüsselt.
5. DKIM-Signatur mit `d=REPLY_DOMAIN`, Envelope-Sender `bounces+f<alias-id>@REPLY_DOMAIN`
   (SPF passt, Bounces landen im Protokoll).
6. Gesperrter Kontakt → still verworfen (250) und protokolliert.

### 2. Antwort: Postfach → Reverse-Alias → Kontakt

1. Absender (`From:`) muss ein **bestätigtes Postfach des Alias-Besitzers** sein.
2. Anti-Spoofing: gültige DKIM-Signatur, aligned zur Postfach-Domain
   (`ALIASD_REPLY_REQUIRE_DKIM`). mailbox.org, Gmail, Stalwart usw. signieren.
3. Verletzungen werden **verworfen und protokolliert** (250 statt 550), weil ein
   5xx nach DATA einen Bounce an den fälschbaren Absender auslösen würde.
4. Umschreiben mit **Header-Whitelist**: nur From/To/Cc/Subject/Date/
   In-Reply-To/References/MIME/Content-*/User-Agent bleiben. Damit verschwinden
   `Received`, `X-Originating-IP`, `Autocrypt`, Provider-Header usw.
   - `From:` → Alias (mit optionalem Anzeigenamen)
   - Reverse-Aliase in To/Cc → echte Adressen
   - neue `Message-ID` auf der Alias-Domain (die alte verrät den Provider);
     `In-Reply-To`/`References` bleiben → Threading funktioniert
   - im Text: Reverse-Aliase → echte Adresse, Postfach-Adresse → Alias
     (zitierte „Am … schrieb …“-Zeilen); signierte/verschlüsselte Mails bleiben unangetastet
5. DKIM-Signatur mit `d=<Alias-Domain>`, Envelope-Sender = Alias.

Mehrere Reverse-Aliase in To/Cc: Postfix stellt sie einzeln zu, jede Kopie
geht an „ihren“ Kontakt – mit identischen, konsistent umgeschriebenen Headern.

### 3. Neue Konversation

UI oder `POST /api/v1/aliases/{id}/contacts {"email": …}` erzeugt einen
Reverse-Alias für eine neue Adresse. Mail dorthin geht als Alias raus.

## Datenmodell

| Tabelle | Zweck |
|---|---|
| `users` | Login-Identität (E-Mail aus Cloudflare Access / Entra ID) |
| `domains` | angenommene Domains; `is_alias_domain` (Aliase anlegbar) oder nur Reverse-Alias-Domain; `owner_id` NULL = geteilt |
| `mailboxes` | echte Postfächer, Verifikation per Mail-Link, PGP-Key + Fingerprint |
| `aliases` + `alias_mailboxes` | Alias → n Postfächer |
| `contacts` | Kontakt je Alias, `reply_email` = Reverse-Alias (unique) |
| `deleted_aliases` | Grabsteine: gelöschte Adressen werden nie neu vergeben |
| `api_keys` | nur SHA-256-Hash gespeichert |
| `email_log` | forward / reply / blocked / refused / bounce / error |

## Login

| Modus | Wie | Wann |
|---|---|---|
| `local` (Standard) | Benutzer und Passwörter in aliasd (scrypt), optional TOTP-2FA mit QR-Code, Sperre nach 5 Fehlversuchen pro Konto bzw. 20 pro IP in 15 min, Sitzungen enden beim Passwortwechsel | kein externer Dienst nötig |
| `cloudflare` | Cloudflare Access vor dem Tunnel, aliasd prüft das `Cf-Access-Jwt-Assertion`-JWT (JWKS + AUD + Issuer). **Entra ID kann als IdP in Access hängen** – dann hast du beides. | passt zu deinem Setup (Tunnel als einziger Ingress) |
| `oidc` | direkter OIDC-Login, z. B. Entra ID (Authorization Code Flow) | ohne Cloudflare Access |
| `dev` | fester Benutzer | nur lokal |

Benutzer entstehen per CLI (`aliasd add-user`), in der UI unter „Benutzer“ (Admins, mit
Startpasswort), per Import, oder – bei `cloudflare`/`oidc` – automatisch beim ersten Login,
wenn die Adresse in `ALIASD_ALLOWED_EMAILS` steht. `local` und Cloudflare Access lassen sich
kombinieren: Access mit Einmalcode davor als zusätzliche Hürde, aliasd-Login dahinter. Admins (Domains-Verwaltung) über
`ALIASD_ADMIN_EMAILS` oder `aliasd add-user --admin`.

UI-Requests sind per CSRF-Token geschützt (HTMX-Header bzw. Formularfeld).

## API

Auth per API-Key: `Authorization: Bearer …`, `Authentication: …` (SimpleLogin-Stil)
oder `X-Api-Key`. CORS ist für `*` offen (Header-Auth, keine Cookies) – nötig für
den Bitwarden-Web-Tresor und Browser-Erweiterungen.

| Endpoint | kompatibel mit |
|---|---|
| `POST /api/v1/aliases {domain, description, local_part?}` | addy.io → Bitwarden-Forwarder „addy.io“ |
| `GET/PATCH/DELETE /api/v1/aliases[/{id}]`, `/api/v1/active-aliases`, `/api/v1/domain-options` | addy.io |
| `GET/POST /api/v1/aliases/{id}/contacts` | eigene Erweiterung |
| `POST /api/alias/random/new?hostname=… {note}` | SimpleLogin → Bitwarden-Forwarder „SimpleLogin“ |
| `GET /api/user_info` | SimpleLogin |

OpenAPI-Doku unter `/api/docs`. **1Password** bietet keine frei konfigurierbaren
Alias-Dienste (nur Fastmail Masked Email) – dort Aliase per UI/CLI/API anlegen.

Cloudflare Access: für `/api/*` eine **Bypass-Policy** anlegen, sonst kommen
Bitwarden-Requests nicht durch (die Keys schützen die API).

## Sicherheitsentscheidungen

- RCPT-Prüfung in Postfix statt im Handler → keine Bounces an Fremde.
- Antworten nur von bestätigten Postfächern **mit** aligned DKIM.
- Postfach darf nicht auf einer eigenen Domain liegen (Schleifen), zusätzlich
  Loop-Header-Zähler.
- Gelöschte Aliase werden nie wieder vergeben (auch die importierten aus SL).
- API-Keys nur als Hash; SL-Keys werden beim Import als Hash übernommen.
- Reinjection-Port nur auf Docker-Bridge/Loopback, ohne Content-Filter.

## Bewusst (noch) nicht drin

- Alembic-Migrationen (aktuell `create_all`; vor dem ersten Schemawechsel einführen)
- Benachrichtigung bei abgelehnten Antworten/Bounces per Mail (nur Protokoll)
- Catch-all / Alias-on-the-fly, Subdomain-Aliase
- Spam-Filter (rspamd vor Postfix bleibt sinnvoll)
- SL-Browser-Erweiterung/App-API (nur der von Bitwarden genutzte Teil)
- Statistiken, Mehrbenutzer-Quotas, 2FA (übernimmt der IdP)
