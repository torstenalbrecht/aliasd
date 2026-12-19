"""Automatic DNS for mail domains via Cloudflare.

Per active domain with dns_managed = true:

  MX      @                        -> ALIASD_HOSTNAME          replace
  TXT     @  (SPF)                 -> ensure "mx" mechanism   merge (keeps includes)
  TXT     <selector>._domainkey    -> DKIM public key         replace
  TXT     _dmarc                   -> DMARC policy            only if missing
  SRV     _submissions/_submission/_imaps  (mail domains)      replace
  CNAME   autoconfig/autodiscover/mta-sts -> tunnel (proxied) replace   [if tunnel configured]
  TXT     _mta-sts                 -> policy id               replace   [if tunnel + MTA-STS]

Globally: A/AAAA for ALIASD_HOSTNAME (+ extra mail hostnames), not proxied.

"replace" removes other records of the same name/type - that is what makes
the switch from Stalwart a single flag flip (Domain.dns_managed).
"""

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .cloudflare import Cloudflare, CloudflareError
from .config import get_settings
from .mail.dkim_util import public_key_txt
from .models import Domain


@dataclass
class Want:
    type: str
    name: str
    content: str = ""
    priority: int | None = None
    data: dict | None = None  # SRV
    proxied: bool = False
    mode: str = "replace"  # replace | spf | create_only

    def body(self) -> dict:
        b = {"type": self.type, "name": self.name, "ttl": 1 if self.proxied else 3600}
        if self.type in ("SRV", "TLSA"):
            b["data"] = self.data
        else:
            b["content"] = self.content
        if self.priority is not None:
            b["priority"] = self.priority
        if self.type in ("A", "AAAA", "CNAME"):
            b["proxied"] = self.proxied
        return b


@dataclass
class Result:
    domain: str
    actions: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def add(self, action: str, w: Want, detail: str = ""):
        self.actions.append({"action": action, "type": w.type, "name": w.name, "detail": detail})


def txt_norm(content: str) -> str:
    """Cloudflare may return TXT content quoted and split into 255-char strings."""
    c = content.strip()
    if c.startswith('"') and c.endswith('"'):
        c = c[1:-1].replace('" "', "")
    return c


def mta_sts_policy(domain: str) -> str:
    st = get_settings()
    mx = "\n".join(f"mx: {h}" for h in st.mail_hostname_list[:1])
    return f"version: STSv1\nmode: {st.mta_sts_mode}\n{mx}\nmax_age: 604800\n"


def mta_sts_id(domain: str) -> str:
    return hashlib.sha256(mta_sts_policy(domain).encode()).hexdigest()[:16]


def tunnel_enabled() -> bool:
    st = get_settings()
    return bool(st.cf_account_id and st.cf_tunnel_id)


def client_hostnames(d: Domain) -> list[str]:
    """Hostnames served by the web app through the tunnel for this domain."""
    st = get_settings()
    if not tunnel_enabled():
        return []
    out = []
    if d.is_mail_domain:
        out += [f"autoconfig.{d.domain}", f"autodiscover.{d.domain}"]
    if st.mta_sts_mode != "none":
        out.append(f"mta-sts.{d.domain}")
    return out


def desired(d: Domain) -> list[Want]:
    st = get_settings()
    host = st.hostname
    spf = " ".join(x for x in ["v=spf1", "mx", d.spf_extra or "", "-all"] if x)
    dmarc = f"v=DMARC1; p={st.dmarc_policy}; adkim=r; aspf=r" + (f"; rua=mailto:{st.dmarc_rua}" if st.dmarc_rua else "")
    w = [
        Want("MX", d.domain, host, priority=10),
        Want("TXT", d.domain, spf, mode="spf"),
        Want("TXT", f"_dmarc.{d.domain}", dmarc, mode="create_only"),
    ]
    dkim_txt = public_key_txt()
    if dkim_txt:
        w.append(Want("TXT", f"{st.dkim_selector}._domainkey.{d.domain}", dkim_txt.decode()))
    if d.is_mail_domain:
        for svc, port in (("_submissions._tcp", 465), ("_submission._tcp", 587), ("_imaps._tcp", 993)):
            w.append(Want("SRV", f"{svc}.{d.domain}", data={"priority": 0, "weight": 1, "port": port, "target": host}))
    target = f"{st.cf_tunnel_id}.cfargotunnel.com"
    for h in client_hostnames(d):
        w.append(Want("CNAME", h, target, proxied=True))
    if tunnel_enabled() and st.mta_sts_mode != "none":
        w.append(Want("TXT", f"_mta-sts.{d.domain}", f"v=STSv1; id={mta_sts_id(d.domain)}"))
    return w


def host_records() -> list[Want]:
    st = get_settings()
    w = []
    for h in st.mail_hostname_list:
        if st.public_ipv4:
            w.append(Want("A", h, st.public_ipv4))
        if st.public_ipv6:
            w.append(Want("AAAA", h, st.public_ipv6))
    return w


# --- DANE -----------------------------------------------------------------------------------

def tlsa_311(cert_path: str | None = None) -> str | None:
    """sha256 of the certificate's SubjectPublicKeyInfo (TLSA 3 1 1), or None
    for a missing or self-signed certificate (that key will be replaced)."""
    from pathlib import Path

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    p = Path(cert_path or get_settings().tls_cert)
    if not p.is_file():
        return None
    cert = x509.load_pem_x509_certificates(p.read_bytes())[0]
    if cert.issuer == cert.subject:
        return None
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashes.Hash(hashes.SHA256())
    h.update(spki)
    return h.finalize().hex()


def tlsa_records() -> list[Want]:
    st = get_settings()
    digest = tlsa_311() if st.dane else None
    if not digest:
        return []
    data = {"usage": 3, "selector": 1, "matching_type": 1, "certificate": digest}
    return [Want("TLSA", f"_25._tcp.{st.hostname}", data=data)]


def ensure_dnssec(cf: Cloudflare, zone: dict, res: Result, dry_run: bool) -> None:
    """Turn on DNSSEC at Cloudflare and report the DS record for the registrar."""
    try:
        info = cf.dnssec(zone["id"])
        status = info.get("status", "disabled")
        if status == "disabled":
            res.actions.append({"action": "create", "type": "DNSSEC", "name": zone["name"], "detail": "aktivieren"})
            if dry_run:
                return
            info = cf.enable_dnssec(zone["id"])
            status = info.get("status", "pending")
        ds = info.get("ds") or ""
        if status == "active":
            res.actions.append({"action": "ok", "type": "DNSSEC", "name": zone["name"], "detail": "aktiv"})
        else:
            res.errors.append(f"DNSSEC {zone['name']}: Status {status} – DS-Record beim Registrar eintragen: {ds}")
    except CloudflareError as e:
        res.errors.append(f"DNSSEC {zone['name']}: {e}")


def _same(w: Want, rec: dict) -> bool:
    if w.type in ("SRV", "TLSA"):
        data = rec.get("data") or {}
        return all(str(data.get(k)).lower() == str(v).lower() for k, v in (w.data or {}).items())
    if w.type == "TXT":
        same = txt_norm(rec.get("content", "")) == w.content
    else:
        same = rec.get("content", "").rstrip(".").lower() == w.content.rstrip(".").lower()
    if w.priority is not None:
        same = same and rec.get("priority") == w.priority
    if w.type in ("A", "AAAA", "CNAME"):
        same = same and bool(rec.get("proxied")) == w.proxied
    return same


def apply_want(cf: Cloudflare, zone_id: str, w: Want, res: Result, dry_run: bool) -> None:
    existing = cf.records(zone_id, w.name, w.type)

    if w.mode == "spf":
        spf = [r for r in existing if txt_norm(r["content"]).startswith("v=spf1")]
        if not spf:
            res.add("create", w, w.content)
            if not dry_run:
                cf.create(zone_id, w.body())
            return
        cur = txt_norm(spf[0]["content"])
        st = get_settings()
        mechs = [m.lstrip("+").lower() for m in cur.split()[1:]]
        covered = "mx" in mechs or f"a:{st.hostname}" in mechs or (
            st.public_ipv4 and f"ip4:{st.public_ipv4}" in mechs)
        if covered:
            res.add("ok", w, cur)
            return
        merged = cur.replace("v=spf1", "v=spf1 mx", 1)
        res.add("update", w, f"{cur} -> {merged}")
        if not dry_run:
            cf.update(zone_id, spf[0]["id"], {**w.body(), "content": merged})
        return

    if w.mode == "create_only":
        if any(txt_norm(r.get("content", "")).startswith(w.content.split(";")[0]) for r in existing):
            res.add("ok", w, "vorhanden, nicht verändert")
            return
        res.add("create", w, w.content)
        if not dry_run:
            cf.create(zone_id, w.body())
        return

    # replace: exactly one record with our content
    matches = [r for r in existing if _same(w, r)]
    others = [r for r in existing if not _same(w, r)]
    if w.type == "TXT" and w.name.split(".")[0] != "_mta-sts" and "._domainkey." not in w.name:
        others = []  # never delete unrelated TXT records at a name
    if matches:
        res.add("ok", w)
    elif others:
        res.add("update", w, f"{others[0].get('content') or others[0].get('data')} -> {w.content or w.data}")
        if not dry_run:
            cf.update(zone_id, others[0]["id"], w.body())
        others = others[1:]
    else:
        res.add("create", w, w.content or json.dumps(w.data))
        if not dry_run:
            cf.create(zone_id, w.body())
    for r in others:
        res.add("delete", w, str(r.get("content") or r.get("data")))
        if not dry_run:
            cf.delete(zone_id, r["id"])


def reconcile_wants(cf: Cloudflare, label: str, wants: list[Want], dry_run: bool) -> Result:
    res = Result(label)
    for w in wants:
        try:
            zone = cf.zone_for(w.name)
            if zone is None:
                res.errors.append(f"{w.name}: keine Cloudflare-Zone gefunden")
                continue
            apply_want(cf, zone["id"], w, res, dry_run)
        except CloudflareError as e:
            res.errors.append(f"{w.type} {w.name}: {e}")
    return res


def reconcile_domain(s: Session, d: Domain, cf: Cloudflare, dry_run: bool = False) -> Result:
    st = get_settings()
    res = reconcile_wants(cf, d.domain, desired(d), dry_run)
    hosts = client_hostnames(d)
    if hosts and not dry_run:
        try:
            added = cf.ensure_tunnel_hostnames(st.cf_account_id, st.cf_tunnel_id, hosts, st.cf_tunnel_service)
            for h in added:
                res.actions.append({"action": "create", "type": "TUNNEL", "name": h, "detail": st.cf_tunnel_service})
        except CloudflareError as e:
            res.errors.append(f"Tunnel: {e}")
    if not dry_run:
        d.dns_status = json.dumps(asdict(res))
        d.dns_checked_at = datetime.now(timezone.utc)
    return res


def reconcile_all(s: Session, cf: Cloudflare | None = None, dry_run: bool = False) -> list[Result]:
    st = get_settings()
    if not st.cf_api_token and cf is None:
        return []
    cf = cf or Cloudflare(st.cf_api_token)
    host = reconcile_wants(cf, "Mailserver-Hostnamen", host_records() + tlsa_records(), dry_run)
    if st.dane and not tlsa_311():
        host.errors.append("DANE: noch kein Let's-Encrypt-Zertifikat, TLSA wird nach der Ausstellung gesetzt")
    results = [host]
    domains = list(s.scalars(select(Domain).where(Domain.active, Domain.dns_managed).order_by(Domain.domain)))
    for d in domains:
        results.append(reconcile_domain(s, d, cf, dry_run))
    if st.dnssec or st.dane:
        sec = Result("DNSSEC")
        zones = {}
        for name in [st.hostname, *(d.domain for d in domains)]:
            try:
                z = cf.zone_for(name)
            except CloudflareError as e:
                sec.errors.append(f"{name}: {e}")
                continue
            if z:
                zones[z["id"]] = z
        for z in zones.values():
            ensure_dnssec(cf, z, sec, dry_run)
        results.append(sec)
    return results
