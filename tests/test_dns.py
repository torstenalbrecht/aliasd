import json
import re

import httpx
import pytest
from sqlalchemy import select

from aliasd.cloudflare import Cloudflare
from aliasd.config import get_settings
from aliasd.db import session_scope
from aliasd.dns import mta_sts_policy, reconcile_all, txt_norm
from aliasd.models import Domain


class FakeCF:
    """In-memory Cloudflare API: zones, dns_records, tunnel configuration."""

    def __init__(self, zones):
        self.zones = {z: f"zone-{i}" for i, z in enumerate(zones)}
        self.records: dict[str, dict] = {}
        self.n = 0
        self.tunnel = {"config": {"ingress": [{"hostname": "alias.example.com", "service": "http://localhost:8000"},
                                              {"service": "http_status:404"}]}}
        self.writes = 0
        self.dnssec_status = {}

    def add(self, zone, **rec):
        self.n += 1
        rid = f"r{self.n}"
        self.records[rid] = {"id": rid, "zone": self.zones[zone], **rec}
        return rid

    def handler(self, req: httpx.Request):
        ok = lambda result: httpx.Response(200, json={"success": True, "result": result})  # noqa: E731
        path, q = req.url.path.replace("/client/v4", ""), req.url.params
        if path == "/zones":
            name = q["name"]
            return ok([{"id": self.zones[name], "name": name}] if name in self.zones else [])
        if m := re.fullmatch(r"/zones/([^/]+)/dnssec", path):
            zid = m.group(1)
            if req.method == "PATCH":
                self.writes += 1
                self.dnssec_status[zid] = "pending"
            return ok({"status": self.dnssec_status.get(zid, "disabled"), "ds": f"{zid}. 3600 IN DS 2371 13 2 ABCDEF"})
        if m := re.fullmatch(r"/accounts/acc/cfd_tunnel/tun/configurations", path):
            if req.method == "PUT":
                self.tunnel = json.loads(req.content)
                self.writes += 1
            return ok(self.tunnel)
        m = re.fullmatch(r"/zones/([^/]+)/dns_records(?:/([^/]+))?", path)
        zone, rid = m.group(1), m.group(2)
        if req.method == "GET":
            return ok([r for r in self.records.values()
                       if r["zone"] == zone and r["name"] == q["name"] and r["type"] == q["type"]])
        self.writes += 1
        if req.method == "POST":
            body = json.loads(req.content)
            self.n += 1
            self.records[f"r{self.n}"] = {"id": f"r{self.n}", "zone": zone, **body}
            return ok(self.records[f"r{self.n}"])
        if req.method == "PUT":
            self.records[rid] = {"id": rid, "zone": zone, **json.loads(req.content)}
            return ok(self.records[rid])
        if req.method == "DELETE":
            del self.records[rid]
            return ok({"id": rid})
        raise AssertionError(req)

    def find(self, name, rtype):
        return [r for r in self.records.values() if r["name"] == name and r["type"] == rtype]


@pytest.fixture
def cfg(monkeypatch):
    st = get_settings()
    for k, v in dict(hostname="mx01.example.com", public_ipv4="203.0.113.7", cf_account_id="acc",
                     cf_tunnel_id="tun", mta_sts_mode="testing", dmarc_policy="quarantine").items():
        monkeypatch.setattr(st, k, v)
    return st


@pytest.fixture
def fake():
    f = FakeCF(["example.com", "nullpointer.test"])
    # state before the switch: domain points to Stalwart, has Google SPF etc.
    f.add("nullpointer.test", type="MX", name="nullpointer.test", content="mail.old-stalwart.de", priority=10)
    f.add("nullpointer.test", type="MX", name="nullpointer.test", content="mail2.old-stalwart.de", priority=20)
    f.add("nullpointer.test", type="TXT", name="nullpointer.test", content='"v=spf1 include:_spf.google.com ~all"')
    f.add("nullpointer.test", type="TXT", name="nullpointer.test", content="google-site-verification=abc")
    f.add("nullpointer.test", type="TXT", name="_dmarc.nullpointer.test", content="v=DMARC1; p=reject")
    return f


def run(fake, dry_run=False):
    cf = Cloudflare("tok", transport=httpx.MockTransport(fake.handler))
    with session_scope() as s:
        return reconcile_all(s, cf, dry_run=dry_run)


def add_domain(**kw):
    with session_scope() as s:
        s.add(Domain(**kw))


def test_reconcile_switches_domain_and_is_idempotent(cfg, fake):
    add_domain(domain="nullpointer.test", is_mail_domain=True, is_alias_domain=False)

    plan = run(fake, dry_run=True)
    assert fake.writes == 0 and any(a["action"] != "ok" for r in plan for a in r.actions)

    res = run(fake)
    assert not [e for r in res for e in r.errors], [r.errors for r in res]

    mx = fake.find("nullpointer.test", "MX")
    assert [(r["content"], r["priority"]) for r in mx] == [("mx01.example.com", 10)]  # old MX gone
    spf = [txt_norm(r["content"]) for r in fake.find("nullpointer.test", "TXT") if "spf1" in r["content"]]
    assert spf == ["v=spf1 mx include:_spf.google.com ~all"]  # merged, includes kept
    assert any("google-site-verification" in r["content"] for r in fake.find("nullpointer.test", "TXT"))
    assert fake.find("_dmarc.nullpointer.test", "TXT")[0]["content"] == "v=DMARC1; p=reject"  # untouched
    dkim = fake.find("sel._domainkey.nullpointer.test", "TXT")
    assert len(dkim) == 1 and dkim[0]["content"].startswith("v=DKIM1; k=rsa; p=")
    srv = fake.find("_submissions._tcp.nullpointer.test", "SRV")[0]["data"]
    assert srv == {"priority": 0, "weight": 1, "port": 465, "target": "mx01.example.com"}
    for h in ("autoconfig", "autodiscover", "mta-sts"):
        c = fake.find(f"{h}.nullpointer.test", "CNAME")[0]
        assert c["content"] == "tun.cfargotunnel.com" and c["proxied"] is True
    assert fake.find("_mta-sts.nullpointer.test", "TXT")[0]["content"].startswith("v=STSv1; id=")
    assert fake.find("mx01.example.com", "A")[0]["content"] == "203.0.113.7"
    assert all(r.get("comment") == "managed by aliasd" for r in fake.find("nullpointer.test", "MX"))

    ingress = fake.tunnel["config"]["ingress"]
    assert ingress[0]["hostname"] == "alias.example.com" and ingress[-1] == {"service": "http_status:404"}
    assert {"hostname": "mta-sts.nullpointer.test", "service": "http://localhost:8000"} in ingress

    with session_scope() as s:
        d = s.scalar(select(Domain))
        assert d.dns_checked_at and json.loads(d.dns_status)["domain"] == "nullpointer.test"

    writes = fake.writes
    again = run(fake)
    assert fake.writes == writes, "second run must not change anything"
    assert all(a["action"] == "ok" for r in again for a in r.actions)


def test_unmanaged_and_alias_only(cfg, fake):
    add_domain(domain="nullpointer.test", is_mail_domain=True, dns_managed=False)
    add_domain(domain="example.com", is_alias_domain=True)
    run(fake)
    assert fake.find("nullpointer.test", "MX")[0]["content"] == "mail.old-stalwart.de"  # not touched
    assert fake.find("example.com", "MX")[0]["content"] == "mx01.example.com"
    assert not fake.find("_imaps._tcp.example.com", "SRV")  # alias-only: no client records
    assert not fake.find("autoconfig.example.com", "CNAME")
    assert fake.find("mta-sts.example.com", "CNAME")


def test_mta_sts_policy(cfg):
    assert mta_sts_policy("x.test") == "version: STSv1\nmode: testing\nmx: mx01.example.com\nmax_age: 604800\n"


def make_cert(tmp_path, self_signed: bool):
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    ca_key = key if self_signed else ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mx01.example.com")])
    issuer = subj if self_signed else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA E9")])
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(issuer).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + timedelta(days=90)).sign(ca_key, hashes.SHA256()))
    p = tmp_path / "fullchain.pem"
    p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    import hashlib

    return p, hashlib.sha256(spki).hexdigest()


def test_dane_tlsa_and_dnssec(cfg, fake, tmp_path, monkeypatch):
    from aliasd.dns import tlsa_311

    add_domain(domain="nullpointer.test", is_mail_domain=True)
    cert, digest = make_cert(tmp_path, self_signed=False)
    monkeypatch.setattr(cfg, "data_dir", str(tmp_path / "data"))
    (tmp_path / "data" / "tls").mkdir(parents=True)
    cert.rename(tmp_path / "data" / "tls" / "fullchain.pem")
    monkeypatch.setattr(cfg, "dane", True)
    assert tlsa_311() == digest

    res = run(fake)
    tlsa = fake.find("_25._tcp.mx01.example.com", "TLSA")
    assert len(tlsa) == 1 and tlsa[0]["data"] == {"usage": 3, "selector": 1, "matching_type": 1, "certificate": digest}
    # DNSSEC switched on for both zones, DS reported while pending
    assert set(fake.dnssec_status.values()) == {"pending"} and len(fake.dnssec_status) == 2
    sec = [r for r in res if r.domain == "DNSSEC"][0]
    assert any("DS record at your registrar" in e for e in sec.errors)

    writes = fake.writes
    for z in fake.dnssec_status:
        fake.dnssec_status[z] = "active"
    again = run(fake)
    assert fake.writes == writes  # idempotent
    assert not [r for r in again if r.domain == "DNSSEC"][0].errors


def test_dane_skips_self_signed(cfg, fake, tmp_path, monkeypatch):
    from aliasd.dns import tlsa_311

    cert, _ = make_cert(tmp_path, self_signed=True)
    assert tlsa_311(str(cert)) is None  # the temporary key would be replaced by Let's Encrypt
    monkeypatch.setattr(cfg, "dane", True)
    monkeypatch.setattr(cfg, "data_dir", str(tmp_path / "nothing"))
    res = run(fake)
    assert not fake.find("_25._tcp.mx01.example.com", "TLSA")
    assert any("no Let's Encrypt certificate yet" in e for e in res[0].errors)
