# aliasd als kompletter Mailserver (Stalwart-Ersatz)

Das All-in-one-Image (`docker-compose.allinone.yml`) macht aus aliasd einen
vollständigen Mailserver: echte Postfächer, Aliase mit Reverse-Aliasen,
Spamfilter, automatisches DNS und Zertifikate über Cloudflare.

## Bausteine

| Prozess | Aufgabe |
|---|---|
| **Postfix** | MX (25), Submission 465/587, Routing per Adresse |
| **Dovecot** | IMAPS 993, Postfachspeicher (Maildir unter `/data/vmail`), LMTP, Quota, Sieve |
| **rspamd** | Spam-Bewertung (Ablehnen/Junk/Greylisting), SPF/DKIM/DMARC-Prüfung, DKIM-Signatur für Submission |
| **aliasd smtp** | Aliase und Reverse-Aliase (wie bisher) |
| **aliasd web** | UI und API, Autoconfig/Autodiscover, MTA-STS |
| **aliasd worker** | Cloudflare-DNS-Abgleich (alle 15 min), Zertifikat erneuern (alle 12 h) |
| PostgreSQL, Redis | eigene Container |

### Routing

```
eingehend :25 ── rspamd ── Postfix ─┬─ Konto / Zusatzadresse ──── LMTP ──▶ Dovecot (Sieve: Spam → Junk)
                                    └─ Alias / ra+… / bounces+ ── aliasd ──▶ Postfach (lokales Konto oder extern)
Client :465/:587 ── Login (App-Passwort) ── rspamd (DKIM-Signatur) ── Postfix ──▶ Internet
```

- Eine Domain kann **Postfächer und Aliase gleichzeitig** haben.
- **Zusatzadressen** (info@, kontakt@) landen direkt im Konto und dürfen als Absender benutzt werden.
- **Plus-Adressen** (`toddi+shop@`) funktionieren für Konten und Aliase.
- **Senden als Alias** über Submission ist erlaubt (gleicher Besitzer). Antworten an Reverse-Aliase
  aus einem lokalen Konto werden lokal per DKIM geprüft, das funktioniert auch vor der DNS-Propagation.

### Sicherheit

- **Login für Mailclients nur mit App-Passwörtern** (pro Gerät, einzeln widerrufbar). In der DB liegt
  nur der SHA-256-Hash, Dovecot prüft per SQL. Das Web-Login ist davon getrennt (lokal mit Passkey/TOTP, oder Cloudflare Access/OIDC).
- Submission: Absender muss zum Login gehören (Konto, Zusatzadresse oder Alias desselben Besitzers).
- Port 25: eigene Adressen als Absender werden abgewiesen (Spoofing), lokale Absender nur über Submission.
- Die Client-IP wird aus ausgehenden Mails entfernt.
- rspamd signiert **nur** authentifizierte Mails (`sign_local = false`), sonst könnte Docker-NAT
  externe Mail „lokal“ aussehen lassen.
- GTUBE und hohe Spam-Scores werden schon beim SMTP-Dialog abgewiesen (kein Backscatter).
- **Sendelimit pro Login** (`ALIASD_SEND_LIMIT_PER_HOUR`/`_PER_DAY`, Standard 200/1000): Ein
  gestohlenes App-Passwort kann so keine Spamwelle über deine IP schicken. Darüber gibt es
  `451 4.7.1 Ratelimit … exceeded`, Mailprogramme versuchen es später erneut. Eingehende Mail
  ist nicht betroffen.
- **Lesender DB-Benutzer** `aliasd_mta` für Postfix und Dovecot: nur `SELECT` auf die sechs
  Tabellen, die sie brauchen. Benutzer, Passwort-Hashes der Weboberfläche und API-Keys sind für
  sie unsichtbar. Wird beim Start angelegt (die gebündelte Postgres-Instanz erlaubt das); geht das
  nicht, steht eine Warnung im Log und es wird der Haupt-Benutzer genutzt.

### Weboberfläche und API

- **Passkeys** (Touch ID, Windows Hello, YubiKey) unter „Mein Zugang“. Benutzerverifikation ist
  Pflicht, der Passkey ersetzt also Passwort *und* zweiten Faktor. Wer einen Passkey, aber kein
  TOTP hat, kann sich nicht mehr nur mit dem Passwort anmelden. Passkeys sind an den Host aus
  `ALIASD_BASE_URL` gebunden: über `http://localhost:8001` (SSH-Tunnel) eingerichtete Passkeys
  gelten nicht für `https://alias.example.com` und umgekehrt.
- **Admins brauchen einen zweiten Faktor** (`ALIASD_REQUIRE_ADMIN_2FA`, Standard an). Ohne
  TOTP/Passkey landet ein Admin nach dem Login auf der Einrichtungsseite. `aliasd set-password
  --reset-2fa` setzt TOTP und Passkeys zurück, wenn das Gerät weg ist.
- **API-Keys mit Rechten und Ablaufdatum**: „Bitwarden (nur anlegen)“, „Nur lesen“, „Verwalten“,
  „Vollzugriff“. Ein Key aus dem Passwortmanager kann so keine Aliase löschen oder auflisten.
  Aus SimpleLogin importierte Keys bekommen „anlegen + lesen“.
- **Security-Header**: strikte CSP ohne Inline-Skripte (htmx und Pico liegen lokal unter
  `/static`, kein CDN), `X-Frame-Options: DENY`, `nosniff`, Referrer-/Permissions-Policy,
  HSTS bei HTTPS.

## Cloudflare

### API-Token

Cloudflare-Dashboard → My Profile → API Tokens → Create Token (Custom):

| Berechtigung | Wofür |
|---|---|
| Zone → Zone → Read | Zonen finden |
| Zone → DNS → Edit | Records setzen, ACME DNS-01 |
| Account → Cloudflare Tunnel → Edit | nur wenn `ALIASD_CF_TUNNEL_ID` gesetzt ist |

Zone Resources: alle Zonen, auf denen Maildomains oder der MX-Hostname liegen.

### Was automatisch gesetzt wird

Für jede aktive Domain mit „DNS automatisch“:

| Record | Verhalten |
|---|---|
| `MX @ → ALIASD_HOSTNAME` | **ersetzt** vorhandene MX-Records (das ist die Umstellung!) |
| `TXT @ v=spf1 …` | vorhandenes SPF bekommt `mx` dazu, Includes bleiben erhalten; ohne SPF wird `v=spf1 mx -all` angelegt |
| `TXT dkim._domainkey` | DKIM-Schlüssel (ein Schlüssel für alle Domains) |
| `TXT _dmarc` | nur wenn noch keiner existiert, eine vorhandene `p=reject`-Policy bleibt |
| `SRV _submissions/_submission/_imaps` | nur bei Postfach-Domains (RFC 6186) |
| `CNAME autoconfig/autodiscover/mta-sts` → Tunnel | mit Tunnel; Ingress-Regeln werden im Tunnel ergänzt, der Catch-all bleibt |
| `TXT _mta-sts` | mit Tunnel und `ALIASD_MTA_STS_MODE` ≠ none |

Global werden `A`/`AAAA` für den MX-Hostnamen aus `ALIASD_PUBLIC_IPV4/6` gesetzt, nicht proxied.
Fremde Records (Verifizierungen, andere TXT) bleiben unangetastet. Alles, was aliasd anlegt,
trägt den Kommentar „managed by aliasd“.

Plan ansehen ohne Änderung: `aliasd dns`. Anwenden: `aliasd dns --apply`. In der UI geht das
unter Domains → „DNS-Plan anzeigen“.

**Manuell bleibt:** der **PTR-Record** der Server-IP bei Hetzner (auf `ALIASD_HOSTNAME`), sonst
landet ausgehende Mail bei vielen Providern im Spam.

### Zertifikat

Let's Encrypt per DNS-01 über denselben Token, für `ALIASD_HOSTNAME` + `ALIASD_MAIL_HOSTNAMES`.
Dazu muss kein Port 80 offen sein. Erste Ausstellung beim Containerstart, Erneuerung durch
den Worker; Postfix und Dovecot werden danach neu geladen. Bis zur ersten Ausstellung läuft
ein selbstsigniertes Zertifikat. Zum Testen `ALIASD_ACME_STAGING=true` setzen (eigenes Limit).
Erneuert wird mit `--reuse-key`: Der Schlüssel bleibt gleich, damit der TLSA-Record gültig bleibt.

### DNSSEC und DANE

DANE sagt anderen Mailservern per DNS, welches Zertifikat dein MX hat. Wer DANE prüft (Posteo,
mailbox.org, web.de/GMX, viele Postfix-Server), stellt dann nur noch verschlüsselt und nur an
diesen Schlüssel zu – ein Angreifer kann weder STARTTLS abschalten noch ein falsches Zertifikat
unterschieben. Voraussetzung ist eine DNSSEC-signierte Zone.

1. `ALIASD_DNSSEC=true`, Container neu starten. aliasd schaltet DNSSEC bei Cloudflare für jede
   verwaltete Zone ein; `aliasd dns` zeigt pro Zone den **DS-Record**.
2. DS-Record beim Registrar eintragen (entfällt, wenn Cloudflare der Registrar ist). Warten, bis
   `aliasd dns` keinen Hinweis mehr zeigt bzw. `aliasd doctor` „DNSSEC active“ meldet.
3. `ALIASD_DANE=true`, Container neu starten. Sobald ein Let's-Encrypt-Zertifikat da ist, legt
   aliasd `_25._tcp.<ALIASD_HOSTNAME> TLSA 3 1 1 <sha256 des Schlüssels>` an und hält ihn aktuell.

Nicht in umgekehrter Reihenfolge: Ein TLSA-Record, der nicht zum Zertifikat passt, macht den
Server für DANE-Absender unerreichbar. Deshalb gibt es keinen TLSA für selbstsignierte
Übergangszertifikate. Prüfen lässt sich das von außen z. B. mit
`https://dane.sys4.de/smtp/<domain>`.

## Selbsttest: `aliasd doctor`

```
dc exec aliasd aliasd doctor            # alles
dc exec aliasd aliasd doctor --offline  # ohne DNS, Blocklisten, Cloudflare
```

Prüft Konfiguration (Secret, DKIM-Pfad, Altlasten wie `RELAY_HOST`, `MX_BIND_IP` vs.
`PUBLIC_IPV4`), Datenbank (Schema-Stand, Admins ohne zweiten Faktor, API-Keys mit Vollzugriff),
Dienste und Warteschlange (mit häufigstem Grund), Zertifikat (Aussteller, Laufzeit, Hostnamen),
DNS je Domain (A, PTR, MX, SPF, DKIM gegen den echten Schlüssel, DMARC, TLSA, DNSSEC),
Blocklisten über den eigenen Resolver und Cloudflare (Token, Zonen, DNSSEC, Tunnel). Jede
Warnung und jeder Fehler hat einen Hinweis, was zu tun ist. Exit-Code 1 bei Fehlern – lässt
sich also auch als Cronjob oder in einem Monitoring nutzen.

### Cloudflare Access (optional)

Mit `ALIASD_AUTH_MODE=local` ist Access nicht nötig. Wer es trotzdem davor setzt (z. B. mit
Einmalcode per Mail als zusätzliche Hürde): Die Hostnamen `autoconfig.*`, `autodiscover.*` und `mta-sts.*` **nicht** hinter Access legen,
Mailclients und fremde Mailserver müssen sie ohne Login erreichen. Die Access-Application
gilt nur für den UI-Hostnamen (plus die Bypass-Regel für `/api/*`).

## Umstieg von Stalwart

Voraussetzung: aliasd läuft auf **eigener IP** (`MX_BIND_IP`) neben Stalwart oder auf einem anderen Server.

```bash
C="docker compose -f docker-compose.allinone.yml exec aliasd aliasd"

# 1. Konten + Domains übernehmen (Domains kommen mit DNS-Automatik AUS)
$C import-stalwart --url https://mail.alter-server.de --owner du@deine-login-adresse.de            # Probelauf
$C import-stalwart --url https://mail.alter-server.de --owner du@deine-login-adresse.de --apply

# 2. Mails kopieren (wiederholbar; kopiert beim zweiten Mal nur Neues)
#    Datei: konto,passwort_auf_stalwart[,stalwart_login]
$C migrate-mail --host mail.alter-server.de --csv /data/stalwart-accounts.csv
#    oder mit Stalwart-Master-User statt Einzelpasswörtern:
#    $C migrate-mail --host … --account toddi@… --master-user master --source-password <secret>

# 3. App-Passwörter in der UI anlegen, Clients testweise auf den neuen Server stellen
#    (z. B. über ALIASD_MAIL_HOSTNAMES=mail2.… oder direkt den MX-Hostnamen)

# 4. Umschalten: in der UI pro Domain „DNS automatisch“ an → MX zeigt auf aliasd
#    (oder: aliasd dns zeigt den Plan, aliasd dns --apply)

# 5. Ein paar Stunden später (MX-TTL) Mails ein letztes Mal nachziehen, Stalwart abschalten
$C migrate-mail --host mail.alter-server.de --csv /data/stalwart-accounts.csv
rm data/aliasd/stalwart-accounts.csv
```

Nicht übernommen werden Passwörter (Clients bekommen App-Passwörter), Sieve-Filter,
Mailinglisten/Gruppen und Stalwarts DKIM-Schlüssel (aliasd setzt seinen eigenen per DNS).

## Backups

Alles Wichtige liegt in `data/` (Postfächer in `data/aliasd/vmail`, Schlüssel, Zertifikate) und
in der Datenbank → passt zu deinem age+rclone-Backup:
`docker compose exec db pg_dump -U aliasd aliasd | age … ` plus `data/aliasd`.

## Bewusst nicht enthalten

- Webmail (lässt sich als eigener Container gegen IMAP/Submission danebenstellen)
- Spam-Lernen aus dem Junk-Ordner (imapsieve → `rspamc learn_spam`), naheliegende Erweiterung
- ManageSieve (Filter vom Client aus bearbeiten), POP3, JMAP, CalDAV/CardDAV
- TLS-RPT-Auswertung, DMARC-Reports
- Alembic-Migrationen: Das Schema hat neue Spalten bekommen. Wer schon eine aliasd-DB hat,
  braucht ein frisches `init-db` oder ALTER TABLE (bisher war nichts produktiv)
