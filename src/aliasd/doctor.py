"""`aliasd doctor`: checks the whole setup and says what to fix.

Every check yields OK / WARN / FAIL / SKIP with a German hint. The
external parts (DNS resolver, Cloudflare, shell commands) are injectable
so the checks can be tested without network.
"""

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .config import get_settings

OK, WARN, FAIL, SKIP = "ok", "warn", "fail", "skip"
SYMBOL = {OK: "✓", WARN: "!", FAIL: "✗", SKIP: "·"}

BLOCKLISTS = ("zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org", "psbl.surriel.com")


@dataclass
class Check:
    group: str
    name: str
    status: str
    detail: str = ""
    hint: str = ""


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)

    def add(self, group, name, status, detail="", hint=""):
        self.checks.append(Check(group, name, status, detail, hint))

    @property
    def failed(self) -> bool:
        return any(c.status == FAIL for c in self.checks)

    def render(self) -> str:
        out, group = [], None
        for c in self.checks:
            if c.group != group:
                group = c.group
                out.append(f"\n{group}")
            line = f"  {SYMBOL[c.status]} {c.name}"
            if c.detail:
                line += f": {c.detail}"
            out.append(line)
            if c.hint and c.status in (WARN, FAIL):
                out.append(f"      → {c.hint}")
        n = {s: sum(1 for c in self.checks if c.status == s) for s in (OK, WARN, FAIL)}
        out.append(f"\n{n[OK]} ok, {n[WARN]} Warnungen, {n[FAIL]} Fehler")
        return "\n".join(out)


# --- DNS helpers --------------------------------------------------------------------------

class Resolver:
    """Thin wrapper around dnspython; returns [] instead of raising."""

    def __init__(self, nameserver: str | None = None):
        import dns.resolver

        self.r = dns.resolver.Resolver(configure=nameserver is None)
        if nameserver:
            host, _, port = nameserver.rpartition(":")
            self.r.nameservers, self.r.port = [host], int(port)
        self.r.lifetime = 6

    def query(self, name: str, rtype: str) -> list[str]:
        import dns.exception
        import dns.resolver

        try:
            return [a.to_text() for a in self.r.resolve(name, rtype)]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as e:
            raise LookupError(str(e)) from e

    def validated(self, name: str, rtype: str) -> bool:
        """True if the (validating) resolver sets the AD flag."""
        import dns.flags
        import dns.message
        import dns.query

        q = dns.message.make_query(name, rtype, want_dnssec=True)
        resp = dns.query.udp(q, self.r.nameservers[0], port=self.r.port, timeout=6)
        return bool(resp.flags & dns.flags.AD)


def _txt(values: list[str]) -> list[str]:
    return ["".join(part.strip('"') for part in v.split('" "')) for v in values]


def _reverse_ip(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))


def _http_get(url: str) -> str:
    import httpx

    return httpx.get(url, timeout=8).raise_for_status().text


def _tcp_connect(host: str, port: int) -> None:
    import socket

    with socket.create_connection((host, port), timeout=8):
        pass


# --- the doctor -------------------------------------------------------------------------------

class Doctor:
    def __init__(self, resolver=None, bl_resolver=None, cf=None, run=subprocess.run, offline=False,
                 http_get=None, tcp_connect=None):
        self.st = get_settings()
        self.resolver = resolver
        self.bl_resolver = bl_resolver
        self.cf = cf
        self.run = run
        self.offline = offline
        self.http_get = http_get or _http_get
        self.tcp_connect = tcp_connect or _tcp_connect
        self.r = Report()
        self.db_down = False

    # every group is isolated: one crash must not hide the other results
    def check(self) -> Report:
        groups = (("Konfiguration", self.config), ("Datenbank", self.database), ("Dienste", self.services),
                  ("Zertifikat", self.certificate), ("Verschlüsselung", self.encryption), ("Netzwerk", self.network), ("DNS", self.dns), ("Blocklisten", self.blocklists),
                  ("Cloudflare", self.cloudflare))
        for name, fn in groups:
            if name in ("DNS", "Cloudflare") and self.db_down:
                self.r.add(name, "Prüfungen", SKIP, "Datenbank nicht erreichbar")
                continue
            try:
                fn()
            except Exception as e:  # pragma: no cover - defensive
                self.r.add(name, "Prüfung abgebrochen", FAIL, f"{type(e).__name__}: {e}".splitlines()[0])
        return self.r

    # --- configuration --------------------------------------------------------------------------

    def config(self):
        g, st, add = "Konfiguration", self.st, self.r.add
        allinone = Path("/etc/supervisor/aliasd.conf").exists() or os.environ.get("ALIASD_ALLINONE") == "1"
        add(g, "Secret-Key", FAIL if st.secret_key in ("", "change-me") or len(st.secret_key) < 16 else OK,
            hint="ALIASD_SECRET_KEY mit `openssl rand -hex 32` setzen")
        add(g, "Login-Modus", FAIL if st.auth_mode == "dev" else OK, st.auth_mode,
            "dev ist nur für lokale Tests – ALIASD_AUTH_MODE=local")
        local_url = "localhost" in st.base_url or "127.0.0.1" in st.base_url
        add(g, "Basis-URL", OK if st.base_url.startswith("https://") or local_url else WARN, st.base_url,
            "ALIASD_BASE_URL auf https://<UI_HOST> setzen (Passkeys, Cookies, HSTS hängen daran)")
        add(g, "Hostname", FAIL if st.hostname in ("", "mx01.example.com") else OK, st.hostname,
            "ALIASD_HOSTNAME auf den MX-Namen setzen, auf den der PTR zeigt")
        if allinone:
            dkim = st.dkim_private_key_path or ""
            add(g, "DKIM-Pfad im Datenvolume", OK if dkim.startswith(st.data_dir + "/") else FAIL, dkim,
                f"ALIASD_DKIM_PRIVATE_KEY_PATH aus .env löschen (Standard {st.data_dir}/dkim.key)")
            leftovers = [k for k, want in (("ALIASD_RELAY_HOST", "127.0.0.1"), ("ALIASD_SMTP_LISTEN_HOST", "127.0.0.1"))
                         if os.environ.get(k) not in (None, "", want)]
            add(g, "Interne Mail-Verdrahtung", WARN if leftovers else OK,
                ", ".join(f"{k}={os.environ[k]}" for k in leftovers),
                "Zeilen aus .env löschen – sie werden im All-in-one-Image ohnehin ignoriert")
            bind = os.environ.get("MX_BIND_IP", "")
            if bind and bind != "0.0.0.0" and st.public_ipv4:
                add(g, "MX_BIND_IP = ALIASD_PUBLIC_IPV4", OK if bind == st.public_ipv4 else FAIL,
                    f"{bind} / {st.public_ipv4}", "Beide müssen die IP sein, auf die PTR und MX zeigen")
        if not st.public_ipv4:
            add(g, "Öffentliche IPv4", WARN, "nicht gesetzt", "ALIASD_PUBLIC_IPV4 setzen (A-Record, PTR-, Blocklisten-Prüfung)")
        add(g, "Sendelimit", OK if st.send_limit_per_hour > 0 else WARN,
            f"{st.send_limit_per_hour}/h, {st.send_limit_per_day}/Tag", "ALIASD_SEND_LIMIT_PER_HOUR > 0 setzen")
        if st.auth_mode == "local":
            add(g, "2FA-Pflicht für Admins", OK if st.require_admin_2fa else WARN,
                hint="ALIASD_REQUIRE_ADMIN_2FA=true")

    # --- database ---------------------------------------------------------------------------------

    def database(self):
        from alembic.migration import MigrationContext
        from alembic.script import ScriptDirectory
        from sqlalchemy import func, select

        from .db import _alembic_config, get_engine, session_scope
        from .models import ApiKey, User

        g, add = "Datenbank", self.r.add
        try:
            with get_engine().connect() as c:
                current = MigrationContext.configure(c).get_current_revision()
        except Exception as e:
            add(g, "Verbindung", FAIL, f"{type(e).__name__}: {e}".splitlines()[0], "ALIASD_DATABASE_URL / db-Container prüfen")
            self.db_down = True
            return
        add(g, "Verbindung", OK)
        head = ScriptDirectory.from_config(_alembic_config()).get_current_head()
        add(g, "Schema", OK if current == head else FAIL, f"{current} (aktuell: {head})", "`aliasd init-db` ausführen")
        if current != head:
            return
        with session_scope() as s:
            admins = s.scalars(select(User).where(User.is_admin)).all()
            weak = [u.email for u in admins if not u.totp_secret and not u.passkeys]
            if self.st.auth_mode == "local":
                add(g, "Admins mit zweitem Faktor", WARN if weak else OK,
                    f"ohne: {', '.join(weak)}" if weak else f"{len(admins)} Admin(s)",
                    "Unter „Mein Zugang“ einen Passkey oder TOTP einrichten")
            full = s.scalar(select(func.count(ApiKey.id)).where(ApiKey.scopes == "full", ApiKey.expires_at.is_(None)))
            add(g, "API-Keys", WARN if full else OK,
                f"{full} mit Vollzugriff und ohne Ablauf" if full else "eingeschränkt",
                "Für Bitwarden einen Key mit „nur anlegen“ erzeugen und den Vollzugriffs-Key widerrufen")
        cf = Path("/etc/postfix/aliasd/recipients.cf")
        if cf.exists():
            user = next((ln.split("=", 1)[1].strip() for ln in cf.read_text().splitlines() if ln.startswith("user")), "")
            ro = bool(self.st.mta_db_user) and user == self.st.mta_db_user
            add(g, "Postfix/Dovecot lesen nur", OK if ro else WARN, user,
                "Lesende Rolle nicht angelegt – Log beim Start prüfen (WARNUNG: lesende DB-Rolle)")

    # --- services + queue --------------------------------------------------------------------------

    def services(self):
        g, add = "Dienste", self.r.add
        if not shutil.which("supervisorctl") and self.run is subprocess.run:
            add(g, "Prozesse", SKIP, "kein supervisorctl (nicht im All-in-one-Container)")
            return
        p = self.run(["supervisorctl", "-c", "/etc/supervisor/aliasd.conf", "status"], capture_output=True, text=True)
        lines = [ln for ln in (p.stdout or "").splitlines() if ln.strip()]
        if lines and lines[0].startswith(("unix://", "error")):
            add(g, "Prozesse", FAIL, "supervisord nicht erreichbar", "Container läuft nicht oder startet gerade neu")
            return
        down = [ln.split()[0] for ln in lines if " RUNNING " not in ln]
        add(g, "Prozesse", FAIL if down or not lines else OK,
            f"nicht laufend: {', '.join(down)}" if down else f"{len(lines)} laufen",
            "`dc logs aliasd` – der Grund steht beim jeweiligen Programm")
        q = self.run(["postqueue", "-j"], capture_output=True, text=True)
        msgs = [json.loads(ln) for ln in (q.stdout or "").splitlines() if ln.startswith("{")]
        reasons = {}
        for m in msgs:
            for rc in m.get("recipients", []):
                reason = (rc.get("delay_reason") or "").split("(")[0].strip()[:60]
                reasons[reason] = reasons.get(reason, 0) + 1
        top = ", ".join(f"{n}× {r}" for r, n in sorted(reasons.items(), key=lambda x: -x[1])[:2])
        add(g, "Warteschlange", OK if len(msgs) < 20 else WARN, f"{len(msgs)} Mails" + (f" ({top})" if top else ""),
            "`dc exec aliasd postqueue -p` zeigt die Gründe")

    # --- encryption at rest / outbound DANE ------------------------------------------------

    def encryption(self):
        from sqlalchemy import select

        from .db import session_scope
        from .mailcrypt import count, maildir_of
        from .mailstack import mail_crypt_dir
        from .models import Account

        g, add, st = "Verschlüsselung", self.r.add, self.st
        if st.mail_crypt:
            key = mail_crypt_dir() / "private.pem"
            add(g, "Mail-Schlüssel", OK if key.exists() else FAIL, str(key),
                "Container neu starten (`aliasd mail-config` legt den Schlüssel an)")
            if not self.db_down:
                with session_scope() as s:
                    emails = list(s.scalars(select(Account.email)))
                plain = sum(count(maildir_of(e))[1] for e in emails)
                add(g, "Gespeicherte Mails", OK if plain == 0 else WARN,
                    "alle verschlüsselt" if plain == 0 else f"{plain} noch unverschlüsselt",
                    "`aliasd encrypt-mail` ausführen")
        else:
            add(g, "Mails auf der Platte", WARN, "unverschlüsselt",
                "ALIASD_MAIL_CRYPT=true setzen, Schlüssel sichern, dann `aliasd encrypt-mail`")
        if not st.outbound_dane:
            add(g, "DANE ausgehend", SKIP, "ALIASD_OUTBOUND_DANE=false")
            return
        if os.environ.get("POSTFIX_RELAYHOST"):
            add(g, "DANE ausgehend", SKIP, "Smarthost – der prüft selbst")
            return
        resolv = Path("/etc/resolv.conf")
        if Path("/etc/supervisor/aliasd.conf").exists():
            ours = resolv.exists() and "aliasd: unbound" in resolv.read_text()
            add(g, "Validierender Resolver", OK if ours else FAIL, "Unbound" if ours else "Docker-DNS",
                "Container neu starten – das Entrypoint stellt den Resolver um")
        if self.offline:
            return
        try:
            ok = (self.bl_resolver or Resolver("127.0.0.1:53")).validated("ietf.org", "A")
            add(g, "DNSSEC-Validierung", OK if ok else FAIL, "aktiv" if ok else "keine AD-Antwort",
                "Unbound-Log prüfen: `dc logs aliasd | grep unbound`")
        except Exception as e:
            add(g, "DNSSEC-Validierung", FAIL, f"{type(e).__name__}: {e}"[:120], "läuft Unbound?")

    # --- certificate --------------------------------------------------------------------------------

    def certificate(self):
        from cryptography import x509

        g, add, st = "Zertifikat", self.r.add, self.st
        p = Path(st.tls_cert)
        if not p.exists():
            add(g, "Datei", SKIP if not Path("/etc/supervisor/aliasd.conf").exists() else FAIL, str(p))
            return
        cert = x509.load_pem_x509_certificates(p.read_bytes())[0]
        if cert.issuer == cert.subject:
            add(g, "Aussteller", WARN, "selbstsigniert",
                "ALIASD_CF_API_TOKEN + ALIASD_ACME_EMAIL setzen, dann `aliasd cert`")
        else:
            add(g, "Aussteller", OK, cert.issuer.rfc4514_string())
        days = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
        add(g, "Gültigkeit", FAIL if days < 7 else WARN if days < 20 else OK, f"noch {days} Tage",
            "Erneuerung prüfen: `dc exec aliasd aliasd cert`")
        try:
            names = set(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
                x509.DNSName))
        except x509.ExtensionNotFound:
            names = set()
        missing = [h for h in st.mail_hostname_list if h not in names]
        add(g, "Hostnamen im Zertifikat", WARN if missing else OK,
            f"fehlt: {', '.join(missing)}" if missing else ", ".join(sorted(names)), "`aliasd cert` erneut ausführen")

    # --- outbound network -------------------------------------------------------------------

    def network(self):
        g, add, st = "Netzwerk", self.r.add, self.st
        if self.offline:
            add(g, "Verbindung nach außen", SKIP, "--offline")
            return
        try:
            body = self.http_get("https://cloudflare.com/cdn-cgi/trace")
            ip = next((ln[3:] for ln in body.splitlines() if ln.startswith("ip=")), "")
            add(g, "HTTPS nach außen", OK, f"Absender-IP {ip or '?'}")
            if st.public_ipv4 and ip and ":" not in ip:
                add(g, "Absender-IP = ALIASD_PUBLIC_IPV4", OK if ip == st.public_ipv4 else FAIL, f"{ip} / {st.public_ipv4}",
                    "Ausgehende Pakete bekommen die falsche IP: SNAT-Regel für die Docker-Netze auf "
                    f"{st.public_ipv4} setzen und alte IPs vom Interface entfernen")
        except Exception as e:
            add(g, "HTTPS nach außen", FAIL, f"{type(e).__name__}: {e}"[:120],
                "Container kommt nicht ins Internet: `docker run --rm busybox ping -c1 1.1.1.1`, "
                "SNAT/Masquerade und ip_forward prüfen")
        if os.environ.get("POSTFIX_RELAYHOST"):
            return
        try:
            self.tcp_connect("gmail-smtp-in.l.google.com", 25)
            add(g, "Port 25 nach außen", OK)
        except Exception as e:
            add(g, "Port 25 nach außen", FAIL, f"{type(e).__name__}: {e}"[:120],
                "Ausgehende Mail bleibt in der Warteschlange: Firewall/Hoster sperrt Port 25 oder "
                "die Absender-IP stimmt nicht – sonst POSTFIX_RELAYHOST nutzen")

    # --- DNS -----------------------------------------------------------------------------------------

    def dns(self):
        from sqlalchemy import select

        from .db import session_scope
        from .dns import tlsa_311
        from .mail.dkim_util import public_key_txt
        from .models import Domain

        g, add, st = "DNS", self.r.add, self.st
        if self.offline:
            add(g, "DNS-Prüfungen", SKIP, "--offline")
            return
        res = self.resolver or Resolver()
        if st.public_ipv4:
            a = res.query(st.hostname, "A")
            add(g, f"A {st.hostname}", OK if st.public_ipv4 in a else FAIL, ", ".join(a) or "fehlt",
                f"A-Record auf {st.public_ipv4} (macht die DNS-Automatik, wenn ALIASD_PUBLIC_IPV4 gesetzt ist)")
            ptr = [x.rstrip(".") for x in res.query(_reverse_ip(st.public_ipv4) + ".in-addr.arpa", "PTR")]
            add(g, f"PTR {st.public_ipv4}", OK if st.hostname in ptr else FAIL, ", ".join(ptr) or "fehlt",
                f"Reverse DNS bei Hetzner auf {st.hostname} setzen (Console → Server → Networking)")
        dkim_want = (public_key_txt() or b"").decode()
        with session_scope() as s:
            domains = [(d.domain, d.dns_managed, d.is_alias_domain or d.is_mail_domain)
                       for d in s.scalars(select(Domain).where(Domain.active).order_by(Domain.domain))]
        for name, managed, receives in domains:
            mx = [x.split()[-1].rstrip(".") for x in res.query(name, "MX")]
            ours = st.hostname in mx
            add(g, f"MX {name}", OK if ours else (FAIL if managed else WARN), ", ".join(mx) or "fehlt",
                "DNS-Automatik einschalten oder MX auf " + st.hostname + " setzen" if receives else "")
            spf = [t for t in _txt(res.query(name, "TXT")) if t.startswith("v=spf1")]
            spf_ok = spf and any(m in spf[0].split() for m in ("mx", "+mx", f"a:{st.hostname}", f"ip4:{st.public_ipv4}"))
            add(g, f"SPF {name}", OK if spf_ok else WARN, spf[0] if spf else "fehlt", "SPF muss `mx` enthalten")
            if dkim_want:
                dk = _txt(res.query(f"{st.dkim_selector}._domainkey.{name}", "TXT"))
                same = any(t.replace(" ", "") == dkim_want.replace(" ", "") for t in dk)
                add(g, f"DKIM {name}", OK if same else FAIL, "passt" if same else ("anderer Schlüssel" if dk else "fehlt"),
                    "DKIM-Record = Ausgabe von `aliasd dkim-dns` (macht die DNS-Automatik)")
            dmarc = [t for t in _txt(res.query(f"_dmarc.{name}", "TXT")) if t.startswith("v=DMARC1")]
            add(g, f"DMARC {name}", OK if dmarc else WARN, dmarc[0] if dmarc else "fehlt", "_dmarc-Record anlegen")
        if st.dane:
            want = tlsa_311()
            have = [x.split()[-1].lower() for x in res.query(f"_25._tcp.{st.hostname}", "TLSA")]
            if not want:
                add(g, "DANE/TLSA", WARN, "noch kein Let's-Encrypt-Zertifikat")
            else:
                add(g, "DANE/TLSA", OK if want in have else FAIL, "passt zum Zertifikat" if want in have else "weicht ab",
                    "Sofort `aliasd dns --apply` – DANE-Absender stellen sonst nicht zu")
            val = self._validating()
            if val:
                try:
                    signed = val.validated(st.hostname, "A")
                    add(g, "DNSSEC", OK if signed else WARN, "validiert" if signed else "Zone nicht signiert",
                        "DS-Record beim Registrar eintragen (siehe `aliasd dns`)")
                except Exception as e:
                    add(g, "DNSSEC", SKIP, f"nicht prüfbar: {e}")

    def _validating(self):
        if self.bl_resolver is not None:
            return self.bl_resolver
        if self.st.rspamd_resolver:
            try:
                return Resolver(self.st.rspamd_resolver)
            except Exception:
                return None
        return None

    # --- blocklists ------------------------------------------------------------------------------------

    def blocklists(self):
        g, add, st = "Blocklisten", self.r.add, self.st
        if self.offline or not st.public_ipv4:
            add(g, "IP-Blocklisten", SKIP, "--offline" if self.offline else "ALIASD_PUBLIC_IPV4 fehlt")
            return
        res = self._validating()
        if res is None:
            add(g, "IP-Blocklisten", SKIP, "kein eigener Resolver (öffentliche Resolver werden geblockt)")
            return
        rev = _reverse_ip(st.public_ipv4)
        for bl in BLOCKLISTS:
            try:
                ans = res.query(f"{rev}.{bl}", "A")
            except LookupError as e:
                add(g, bl, SKIP, f"nicht erreichbar ({e})")
                continue
            if not ans:
                add(g, bl, OK, "nicht gelistet")
            elif all(a.startswith("127.255.255.") for a in ans):
                add(g, bl, SKIP, "Abfrage vom Betreiber blockiert")
            else:
                add(g, bl, FAIL, f"gelistet ({', '.join(ans)})", f"Delisting beim Betreiber von {bl} beantragen")

    # --- Cloudflare ------------------------------------------------------------------------------------------

    def cloudflare(self):
        from sqlalchemy import select

        from .cloudflare import Cloudflare, CloudflareError
        from .db import session_scope
        from .models import Domain

        g, add, st = "Cloudflare", self.r.add, self.st
        if not st.cf_api_token:
            add(g, "API-Token", SKIP, "nicht gesetzt – DNS-, Zertifikats- und DANE-Automatik aus")
            return
        if self.offline:
            add(g, "API-Token", SKIP, "--offline")
            return
        cf = self.cf or Cloudflare(st.cf_api_token)
        try:
            info = cf._call("GET", "/user/tokens/verify") or {}
            add(g, "API-Token", OK if info.get("status") == "active" else FAIL, info.get("status", "?"),
                "Token im Cloudflare-Dashboard prüfen")
        except CloudflareError as e:
            add(g, "API-Token", FAIL, str(e), "Token ungültig oder abgelaufen")
            return
        with session_scope() as s:
            names = [st.hostname] + [d.domain for d in s.scalars(select(Domain).where(Domain.active, Domain.dns_managed))]
        for name in names:
            try:
                z = cf.zone_for(name)
            except CloudflareError as e:
                add(g, f"Zone für {name}", FAIL, str(e))
                continue
            add(g, f"Zone für {name}", OK if z else FAIL, z["name"] if z else "nicht sichtbar",
                "Zone Resources des Tokens erweitern (All zones from an account)")
            if z and (st.dnssec or st.dane):
                try:
                    ds = cf.dnssec(z["id"])
                    status = ds.get("status", "?")
                    add(g, f"DNSSEC {z['name']}", OK if status == "active" else WARN, status,
                        f"DS beim Registrar eintragen: {ds.get('ds', '')}")
                except CloudflareError as e:
                    add(g, f"DNSSEC {z['name']}", WARN, str(e), "Token braucht Zone → DNS → Edit")
        if st.cf_tunnel_id:
            try:
                cf._call("GET", f"/accounts/{st.cf_account_id}/cfd_tunnel/{st.cf_tunnel_id}/configurations")
                add(g, "Tunnel", OK, st.cf_tunnel_id)
            except CloudflareError as e:
                add(g, "Tunnel", FAIL, str(e), "Account-/Tunnel-ID und Recht „Cloudflare Tunnel → Edit“ prüfen")


def run(offline: bool = False) -> Report:
    return Doctor(offline=offline).check()
