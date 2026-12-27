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
        out.append(f"\n{n[OK]} ok, {n[WARN]} warnings, {n[FAIL]} errors")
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
        groups = (("Configuration", self.config), ("Database", self.database), ("Services", self.services),
                  ("Certificate", self.certificate), ("Encryption", self.encryption), ("Network", self.network), ("DNS", self.dns), ("Blocklists", self.blocklists),
                  ("Cloudflare", self.cloudflare))
        for name, fn in groups:
            if name in ("DNS", "Cloudflare") and self.db_down:
                self.r.add(name, "Checks", SKIP, "database not reachable")
                continue
            try:
                fn()
            except Exception as e:  # pragma: no cover - defensive
                self.r.add(name, "Check aborted", FAIL, f"{type(e).__name__}: {e}".splitlines()[0])
        return self.r

    # --- configuration --------------------------------------------------------------------------

    def config(self):
        g, st, add = "Configuration", self.st, self.r.add
        allinone = Path("/etc/supervisor/aliasd.conf").exists() or os.environ.get("ALIASD_ALLINONE") == "1"
        add(g, "Secret key", FAIL if st.secret_key in ("", "change-me") or len(st.secret_key) < 16 else OK,
            hint="set ALIASD_SECRET_KEY with `openssl rand -hex 32`")
        add(g, "Login mode", FAIL if st.auth_mode == "dev" else OK, st.auth_mode,
            "dev is only for local tests – ALIASD_AUTH_MODE=local")
        local_url = "localhost" in st.base_url or "127.0.0.1" in st.base_url
        add(g, "Base URL", OK if st.base_url.startswith("https://") or local_url else WARN, st.base_url,
            "set ALIASD_BASE_URL to https://<UI_HOST> (passkeys, cookies, HSTS depend on it)")
        add(g, "Hostname", FAIL if st.hostname in ("", "mx01.example.com") else OK, st.hostname,
            "set ALIASD_HOSTNAME to the MX name the PTR points to")
        if allinone:
            dkim = st.dkim_private_key_path or ""
            add(g, "DKIM path in the data volume", OK if dkim.startswith(st.data_dir + "/") else FAIL, dkim,
                f"delete ALIASD_DKIM_PRIVATE_KEY_PATH from .env (default {st.data_dir}/dkim.key)")
            leftovers = [k for k, want in (("ALIASD_RELAY_HOST", "127.0.0.1"), ("ALIASD_SMTP_LISTEN_HOST", "127.0.0.1"))
                         if os.environ.get(k) not in (None, "", want)]
            add(g, "Internal mail wiring", WARN if leftovers else OK,
                ", ".join(f"{k}={os.environ[k]}" for k in leftovers),
                "delete the lines from .env – the all-in-one image ignores them anyway")
            bind = os.environ.get("MX_BIND_IP", "")
            if bind and bind != "0.0.0.0" and st.public_ipv4:
                add(g, "MX_BIND_IP = ALIASD_PUBLIC_IPV4", OK if bind == st.public_ipv4 else FAIL,
                    f"{bind} / {st.public_ipv4}", "both must be the IP that PTR and MX point to")
        if not st.public_ipv4:
            add(g, "Public IPv4", WARN, "not set", "set ALIASD_PUBLIC_IPV4 (A record, PTR and blocklist checks)")
        add(g, "Sending limit", OK if st.send_limit_per_hour > 0 else WARN,
            f"{st.send_limit_per_hour}/h, {st.send_limit_per_day}/day", "set ALIASD_SEND_LIMIT_PER_HOUR > 0")
        if st.auth_mode == "local":
            add(g, "2FA required for admins", OK if st.require_admin_2fa else WARN,
                hint="ALIASD_REQUIRE_ADMIN_2FA=true")

    # --- database ---------------------------------------------------------------------------------

    def database(self):
        from alembic.migration import MigrationContext
        from alembic.script import ScriptDirectory
        from sqlalchemy import func, select

        from .db import _alembic_config, get_engine, session_scope
        from .models import ApiKey, User

        g, add = "Database", self.r.add
        try:
            with get_engine().connect() as c:
                current = MigrationContext.configure(c).get_current_revision()
        except Exception as e:
            add(g, "Connection", FAIL, f"{type(e).__name__}: {e}".splitlines()[0], "check ALIASD_DATABASE_URL / the db container")
            self.db_down = True
            return
        add(g, "Connection", OK)
        head = ScriptDirectory.from_config(_alembic_config()).get_current_head()
        add(g, "Schema", OK if current == head else FAIL, f"{current} (latest: {head})", "run `aliasd init-db`")
        if current != head:
            return
        with session_scope() as s:
            admins = s.scalars(select(User).where(User.is_admin)).all()
            weak = [u.email for u in admins if not u.totp_secret and not u.passkeys]
            if self.st.auth_mode == "local":
                add(g, "Admins with a second factor", WARN if weak else OK,
                    f"without: {', '.join(weak)}" if weak else f"{len(admins)} admin(s)",
                    "set up a passkey or TOTP under “My account”")
            full = s.scalar(select(func.count(ApiKey.id)).where(ApiKey.scopes == "full", ApiKey.expires_at.is_(None)))
            add(g, "API keys", WARN if full else OK,
                f"{full} with full access and no expiry" if full else "restricted",
                "create a “create only” key for Bitwarden and revoke the full-access key")
        cf = Path("/etc/postfix/aliasd/recipients.cf")
        if cf.exists():
            user = next((ln.split("=", 1)[1].strip() for ln in cf.read_text().splitlines() if ln.startswith("user")), "")
            ro = bool(self.st.mta_db_user) and user == self.st.mta_db_user
            add(g, "Postfix/Dovecot read-only", OK if ro else WARN, user,
                "read-only role not created – check the startup log (WARNING: read-only DB role)")

    # --- services + queue --------------------------------------------------------------------------

    def services(self):
        g, add = "Services", self.r.add
        if not shutil.which("supervisorctl") and self.run is subprocess.run:
            add(g, "Processes", SKIP, "no supervisorctl (not in the all-in-one container)")
            return
        p = self.run(["supervisorctl", "-c", "/etc/supervisor/aliasd.conf", "status"], capture_output=True, text=True)
        lines = [ln for ln in (p.stdout or "").splitlines() if ln.strip()]
        if lines and lines[0].startswith(("unix://", "error")):
            add(g, "Processes", FAIL, "supervisord not reachable", "the container is not running or is restarting")
            return
        down = [ln.split()[0] for ln in lines if " RUNNING " not in ln]
        add(g, "Processes", FAIL if down or not lines else OK,
            f"not running: {', '.join(down)}" if down else f"{len(lines)} running",
            "`dc logs aliasd` – the reason is next to the program in question")
        q = self.run(["postqueue", "-j"], capture_output=True, text=True)
        msgs = [json.loads(ln) for ln in (q.stdout or "").splitlines() if ln.startswith("{")]
        reasons = {}
        for m in msgs:
            for rc in m.get("recipients", []):
                reason = (rc.get("delay_reason") or "").split("(")[0].strip()[:60]
                reasons[reason] = reasons.get(reason, 0) + 1
        top = ", ".join(f"{n}× {r}" for r, n in sorted(reasons.items(), key=lambda x: -x[1])[:2])
        add(g, "Queue", OK if len(msgs) < 20 else WARN, f"{len(msgs)} messages" + (f" ({top})" if top else ""),
            "`dc exec aliasd postqueue -p` shows the reasons")

    # --- encryption at rest / outbound DANE ------------------------------------------------

    def encryption(self):
        from sqlalchemy import select

        from .db import session_scope
        from .mailcrypt import count, maildir_of
        from .mailstack import mail_crypt_dir
        from .models import Account

        g, add, st = "Encryption", self.r.add, self.st
        if st.mail_crypt:
            key = mail_crypt_dir() / "private.pem"
            add(g, "Mail key", OK if key.exists() else FAIL, str(key),
                "restart the container (`aliasd mail-config` creates the key)")
            if not self.db_down:
                with session_scope() as s:
                    emails = list(s.scalars(select(Account.email)))
                plain = sum(count(maildir_of(e))[1] for e in emails)
                add(g, "Stored mail", OK if plain == 0 else WARN,
                    "all encrypted" if plain == 0 else f"{plain} still unencrypted",
                    "run `aliasd encrypt-mail`")
        else:
            add(g, "Mail on disk", WARN, "unencrypted",
                "set ALIASD_MAIL_CRYPT=true, back up the key, then run `aliasd encrypt-mail`")
        if not st.outbound_dane:
            add(g, "Outbound DANE", SKIP, "ALIASD_OUTBOUND_DANE=false")
            return
        if os.environ.get("POSTFIX_RELAYHOST"):
            add(g, "Outbound DANE", SKIP, "smarthost – it does its own checks")
            return
        resolv = Path("/etc/resolv.conf")
        if Path("/etc/supervisor/aliasd.conf").exists():
            ours = resolv.exists() and "aliasd: unbound" in resolv.read_text()
            add(g, "Validating resolver", OK if ours else FAIL, "Unbound" if ours else "Docker DNS",
                "restart the container – the entrypoint switches the resolver")
        if self.offline:
            return
        try:
            ok = (self.bl_resolver or Resolver("127.0.0.1:53")).validated("ietf.org", "A")
            add(g, "DNSSEC validation", OK if ok else FAIL, "active" if ok else "no AD response",
                "check the Unbound log: `dc logs aliasd | grep unbound`")
        except Exception as e:
            add(g, "DNSSEC validation", FAIL, f"{type(e).__name__}: {e}"[:120], "is Unbound running?")

    # --- certificate --------------------------------------------------------------------------------

    def certificate(self):
        from cryptography import x509

        g, add, st = "Certificate", self.r.add, self.st
        p = Path(st.tls_cert)
        if not p.exists():
            add(g, "File", SKIP if not Path("/etc/supervisor/aliasd.conf").exists() else FAIL, str(p))
            return
        cert = x509.load_pem_x509_certificates(p.read_bytes())[0]
        if cert.issuer == cert.subject:
            add(g, "Issuer", WARN, "self-signed",
                "set ALIASD_CF_API_TOKEN + ALIASD_ACME_EMAIL, then run `aliasd cert`")
        else:
            add(g, "Issuer", OK, cert.issuer.rfc4514_string())
        days = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
        add(g, "Validity", FAIL if days < 7 else WARN if days < 20 else OK, f"{days} days left",
            "check the renewal: `dc exec aliasd aliasd cert`")
        try:
            names = set(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
                x509.DNSName))
        except x509.ExtensionNotFound:
            names = set()
        missing = [h for h in st.mail_hostname_list if h not in names]
        add(g, "Hostnames in the certificate", WARN if missing else OK,
            f"missing: {', '.join(missing)}" if missing else ", ".join(sorted(names)), "run `aliasd cert` again")

    # --- outbound network -------------------------------------------------------------------

    def network(self):
        g, add, st = "Network", self.r.add, self.st
        if self.offline:
            add(g, "Outbound connection", SKIP, "--offline")
            return
        try:
            body = self.http_get("https://cloudflare.com/cdn-cgi/trace")
            ip = next((ln[3:] for ln in body.splitlines() if ln.startswith("ip=")), "")
            add(g, "Outbound HTTPS", OK, f"sender IP {ip or '?'}")
            if st.public_ipv4 and ip and ":" not in ip:
                add(g, "Sender IP = ALIASD_PUBLIC_IPV4", OK if ip == st.public_ipv4 else FAIL, f"{ip} / {st.public_ipv4}",
                    "outgoing packets get the wrong IP: set the SNAT rule for the Docker networks to "
                    f"{st.public_ipv4} and remove old IPs from the interface")
        except Exception as e:
            add(g, "Outbound HTTPS", FAIL, f"{type(e).__name__}: {e}"[:120],
                "the container has no internet access: `docker run --rm busybox ping -c1 1.1.1.1`, "
                "check SNAT/masquerade and ip_forward")
        if os.environ.get("POSTFIX_RELAYHOST"):
            return
        try:
            self.tcp_connect("gmail-smtp-in.l.google.com", 25)
            add(g, "Outbound port 25", OK)
        except Exception as e:
            add(g, "Outbound port 25", FAIL, f"{type(e).__name__}: {e}"[:120],
                "outgoing mail stays in the queue: the firewall/hoster blocks port 25 or "
                "the sender IP is wrong – otherwise use POSTFIX_RELAYHOST")

    # --- DNS -----------------------------------------------------------------------------------------

    def dns(self):
        from sqlalchemy import select

        from .db import session_scope
        from .dns import tlsa_311
        from .mail.dkim_util import public_key_txt
        from .models import Domain

        g, add, st = "DNS", self.r.add, self.st
        if self.offline:
            add(g, "DNS checks", SKIP, "--offline")
            return
        res = self.resolver or Resolver()
        if st.public_ipv4:
            a = res.query(st.hostname, "A")
            add(g, f"A {st.hostname}", OK if st.public_ipv4 in a else FAIL, ", ".join(a) or "missing",
                f"A record to {st.public_ipv4} (done by the DNS automation if ALIASD_PUBLIC_IPV4 is set)")
            ptr = [x.rstrip(".") for x in res.query(_reverse_ip(st.public_ipv4) + ".in-addr.arpa", "PTR")]
            add(g, f"PTR {st.public_ipv4}", OK if st.hostname in ptr else FAIL, ", ".join(ptr) or "missing",
                f"set the reverse DNS at Hetzner to {st.hostname} (Console → Server → Networking)")
        dkim_want = (public_key_txt() or b"").decode()
        with session_scope() as s:
            domains = [(d.domain, d.dns_managed, d.is_alias_domain or d.is_mail_domain)
                       for d in s.scalars(select(Domain).where(Domain.active).order_by(Domain.domain))]
        for name, managed, receives in domains:
            mx = [x.split()[-1].rstrip(".") for x in res.query(name, "MX")]
            ours = st.hostname in mx
            add(g, f"MX {name}", OK if ours else (FAIL if managed else WARN), ", ".join(mx) or "missing",
                "switch on the DNS automation or set the MX to " + st.hostname if receives else "")
            spf = [t for t in _txt(res.query(name, "TXT")) if t.startswith("v=spf1")]
            spf_ok = spf and any(m in spf[0].split() for m in ("mx", "+mx", f"a:{st.hostname}", f"ip4:{st.public_ipv4}"))
            add(g, f"SPF {name}", OK if spf_ok else WARN, spf[0] if spf else "missing", "SPF must contain `mx`")
            if dkim_want:
                dk = _txt(res.query(f"{st.dkim_selector}._domainkey.{name}", "TXT"))
                same = any(t.replace(" ", "") == dkim_want.replace(" ", "") for t in dk)
                add(g, f"DKIM {name}", OK if same else FAIL, "matches" if same else ("different key" if dk else "missing"),
                    "DKIM record = output of `aliasd dkim-dns` (done by the DNS automation)")
            dmarc = [t for t in _txt(res.query(f"_dmarc.{name}", "TXT")) if t.startswith("v=DMARC1")]
            add(g, f"DMARC {name}", OK if dmarc else WARN, dmarc[0] if dmarc else "missing", "create a _dmarc record")
        if st.dane:
            want = tlsa_311()
            have = [x.split()[-1].lower() for x in res.query(f"_25._tcp.{st.hostname}", "TLSA")]
            if not want:
                add(g, "DANE/TLSA", WARN, "no Let's Encrypt certificate yet")
            else:
                add(g, "DANE/TLSA", OK if want in have else FAIL, "matches the certificate" if want in have else "differs",
                    "run `aliasd dns --apply` right away – otherwise DANE senders won't deliver")
            val = self._validating()
            if val:
                try:
                    signed = val.validated(st.hostname, "A")
                    add(g, "DNSSEC", OK if signed else WARN, "validated" if signed else "zone not signed",
                        "add the DS record at your registrar (see `aliasd dns`)")
                except Exception as e:
                    add(g, "DNSSEC", SKIP, f"cannot be checked: {e}")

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
        g, add, st = "Blocklists", self.r.add, self.st
        if self.offline or not st.public_ipv4:
            add(g, "IP blocklists", SKIP, "--offline" if self.offline else "ALIASD_PUBLIC_IPV4 is missing")
            return
        res = self._validating()
        if res is None:
            add(g, "IP blocklists", SKIP, "no resolver of your own (public resolvers are blocked)")
            return
        rev = _reverse_ip(st.public_ipv4)
        for bl in BLOCKLISTS:
            try:
                ans = res.query(f"{rev}.{bl}", "A")
            except LookupError as e:
                add(g, bl, SKIP, f"not reachable ({e})")
                continue
            if not ans:
                add(g, bl, OK, "not listed")
            elif all(a.startswith("127.255.255.") for a in ans):
                add(g, bl, SKIP, "query blocked by the operator")
            else:
                add(g, bl, FAIL, f"listed ({', '.join(ans)})", f"Delisting: request it from the operator of {bl}")

    # --- Cloudflare ------------------------------------------------------------------------------------------

    def cloudflare(self):
        from sqlalchemy import select

        from .cloudflare import Cloudflare, CloudflareError
        from .db import session_scope
        from .models import Domain

        g, add, st = "Cloudflare", self.r.add, self.st
        if not st.cf_api_token:
            add(g, "API token", SKIP, "not set – DNS, certificate and DANE automation off")
            return
        if self.offline:
            add(g, "API token", SKIP, "--offline")
            return
        cf = self.cf or Cloudflare(st.cf_api_token)
        try:
            info = cf._call("GET", "/user/tokens/verify") or {}
            add(g, "API token", OK if info.get("status") == "active" else FAIL, info.get("status", "?"),
                "check the token in the Cloudflare dashboard")
        except CloudflareError as e:
            add(g, "API token", FAIL, str(e), "token invalid or expired")
            return
        with session_scope() as s:
            names = [st.hostname] + [d.domain for d in s.scalars(select(Domain).where(Domain.active, Domain.dns_managed))]
        for name in names:
            try:
                z = cf.zone_for(name)
            except CloudflareError as e:
                add(g, f"Zone for {name}", FAIL, str(e))
                continue
            add(g, f"Zone for {name}", OK if z else FAIL, z["name"] if z else "not visible",
                "extend the token's Zone Resources (All zones from an account)")
            if z and (st.dnssec or st.dane):
                try:
                    ds = cf.dnssec(z["id"])
                    status = ds.get("status", "?")
                    add(g, f"DNSSEC {z['name']}", OK if status == "active" else WARN, status,
                        f"add the DS at your registrar: {ds.get('ds', '')}")
                except CloudflareError as e:
                    add(g, f"DNSSEC {z['name']}", WARN, str(e), "token needs Zone → DNS → Edit")
        if st.cf_tunnel_id:
            try:
                cf._call("GET", f"/accounts/{st.cf_account_id}/cfd_tunnel/{st.cf_tunnel_id}/configurations")
                add(g, "Tunnel", OK, st.cf_tunnel_id)
            except CloudflareError as e:
                add(g, "Tunnel", FAIL, str(e), "check the account/tunnel ID and the permission “Cloudflare Tunnel → Edit”")


def run(offline: bool = False) -> Report:
    return Doctor(offline=offline).check()
