import subprocess

import pytest

from aliasd import doctor
from aliasd.config import get_settings
from aliasd.db import session_scope
from aliasd.models import Domain


class FakeResolver:
    def __init__(self, records):
        self.records = records

    def query(self, name, rtype):
        v = self.records.get((name, rtype), [])
        if isinstance(v, Exception):
            raise v
        return v


def add_domain(**kw):
    with session_scope() as s:
        s.add(Domain(**kw))


def fake_run(stdout_status, queue=""):
    def run(cmd, **kw):
        out = stdout_status if cmd[0] == "supervisorctl" else queue
        return subprocess.CompletedProcess(cmd, 0, out, "")
    return run


@pytest.fixture
def st(monkeypatch, tmp_path):
    s = get_settings()
    monkeypatch.setattr(s, "hostname", "mx01.example.com")
    monkeypatch.setattr(s, "public_ipv4", "203.0.113.5")
    monkeypatch.setattr(s, "secret_key", "x" * 32)
    monkeypatch.setattr(s, "auth_mode", "local")
    monkeypatch.setattr(s, "base_url", "https://mail.example.com")
    monkeypatch.setattr(s, "cf_api_token", "")
    monkeypatch.setattr(s, "data_dir", str(tmp_path))
    # never touch the network from tests
    monkeypatch.setattr(doctor, "_http_get", lambda url: "ip=203.0.113.5\n")
    monkeypatch.setattr(doctor, "_tcp_connect", lambda host, port: None)
    return s


def status_of(report, name):
    return next(c for c in report.checks if c.name == name)


def test_dns_and_services(st):
    add_domain(domain="example.com", is_mail_domain=True)
    add_domain(domain="broken.test", is_alias_domain=True, dns_managed=False)
    res = FakeResolver({
        ("mx01.example.com", "A"): ["203.0.113.5"],
        ("5.113.0.203.in-addr.arpa", "PTR"): ["mx01.example.com."],
        ("example.com", "MX"): ["10 mx01.example.com."],
        ("example.com", "TXT"): ['"v=spf1 mx -all"'],
        ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=quarantine"'],
        ("broken.test", "MX"): ["10 mx.other.net."],
    })
    bl = FakeResolver({("5.113.0.203.zen.spamhaus.org", "A"): ["127.0.0.2"],
                       ("5.113.0.203.bl.spamcop.net", "A"): LookupError("timeout"),
                       ("5.113.0.203.psbl.surriel.com", "A"): ["127.255.255.254"]})
    sup = "aliasd-web RUNNING pid 1\npostfix FATAL Exited too quickly\n"
    queue = '{"queue_id":"A","recipients":[{"address":"x@y","delay_reason":"connect to y[1.2.3.4]:25: Connection timed out"}]}\n'
    r = doctor.Doctor(resolver=res, bl_resolver=bl, run=fake_run(sup, queue)).check()

    assert status_of(r, "A mx01.example.com").status == doctor.OK
    assert status_of(r, "PTR 203.0.113.5").status == doctor.OK
    assert status_of(r, "MX example.com").status == doctor.OK
    assert status_of(r, "SPF example.com").status == doctor.OK
    assert status_of(r, "DMARC example.com").status == doctor.OK
    assert status_of(r, "MX broken.test").status == doctor.WARN  # not DNS-managed → warning only
    assert status_of(r, "zen.spamhaus.org").status == doctor.FAIL
    assert status_of(r, "bl.spamcop.net").status == doctor.SKIP
    assert status_of(r, "psbl.surriel.com").status == doctor.SKIP
    assert status_of(r, "b.barracudacentral.org").status == doctor.OK
    p = status_of(r, "Prozesse")
    assert p.status == doctor.FAIL and "postfix" in p.detail
    assert "Connection timed out" in status_of(r, "Warteschlange").detail
    assert r.failed
    text = r.render()
    assert "✗ zen.spamhaus.org" in text and "→ Delisting" in text


def test_config_pitfalls(st, monkeypatch):
    monkeypatch.setattr(st, "secret_key", "change-me")
    monkeypatch.setattr(st, "auth_mode", "dev")
    monkeypatch.setattr(st, "dkim_private_key_path", "/run/secrets/dkim.key")
    monkeypatch.setenv("ALIASD_ALLINONE", "1")
    monkeypatch.setenv("ALIASD_RELAY_HOST", "host.docker.internal")
    monkeypatch.setenv("MX_BIND_IP", "198.51.100.9")
    r = doctor.Doctor(offline=True, run=fake_run("aliasd-web RUNNING pid 1\n")).check()
    assert status_of(r, "Secret-Key").status == doctor.FAIL
    assert status_of(r, "Login-Modus").status == doctor.FAIL
    assert status_of(r, "DKIM-Pfad im Datenvolume").status == doctor.FAIL
    assert status_of(r, "Interne Mail-Verdrahtung").status == doctor.WARN
    assert status_of(r, "MX_BIND_IP = ALIASD_PUBLIC_IPV4").status == doctor.FAIL
    assert status_of(r, "Schema").status == doctor.OK


def test_admin_without_second_factor_and_full_keys(st):
    from aliasd.localauth import hash_password
    from aliasd.models import User
    from aliasd.services import create_api_key

    with session_scope() as s:
        u = User(email="boss@example.com", is_admin=True, password_hash=hash_password("x" * 14))
        s.add(u)
        s.flush()
        create_api_key(s, u, "alt", scopes="full")
    r = doctor.Doctor(offline=True, run=fake_run("a RUNNING\n")).check()
    assert "boss@example.com" in status_of(r, "Admins mit zweitem Faktor").detail
    assert status_of(r, "API-Keys").status == doctor.WARN


def test_network_wrong_source_ip_and_blocked_port(st):
    def boom(*a):
        raise TimeoutError("timed out")

    r = doctor.Doctor(resolver=FakeResolver({}), bl_resolver=FakeResolver({}), run=fake_run("a RUNNING\n"),
                      http_get=lambda url: "fl=1\nip=198.51.100.9\nts=1\n", tcp_connect=boom).check()
    c = status_of(r, "Absender-IP = ALIASD_PUBLIC_IPV4")
    assert c.status == doctor.FAIL and "198.51.100.9" in c.detail
    assert status_of(r, "Port 25 nach außen").status == doctor.FAIL

    r = doctor.Doctor(resolver=FakeResolver({}), bl_resolver=FakeResolver({}), run=fake_run("a RUNNING\n"),
                      http_get=boom, tcp_connect=lambda h, p: None).check()
    assert status_of(r, "HTTPS nach außen").status == doctor.FAIL
    assert status_of(r, "Port 25 nach außen").status == doctor.OK

    r = doctor.Doctor(resolver=FakeResolver({}), bl_resolver=FakeResolver({}), run=fake_run("a RUNNING\n"),
                      http_get=lambda url: "ip=203.0.113.5\n", tcp_connect=lambda h, p: None).check()
    assert status_of(r, "Absender-IP = ALIASD_PUBLIC_IPV4").status == doctor.OK
