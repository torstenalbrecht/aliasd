import re
import time

import pytest
from fastapi.testclient import TestClient

from aliasd import localauth as la
from aliasd.config import get_settings
from aliasd.db import session_scope
from aliasd.models import User
from aliasd.web.app import create_app


def test_password_hash_and_rfc6238_vector():
    h = la.hash_password("correct horse battery")
    assert h.startswith("scrypt$") and la.verify_password("correct horse battery", h)
    assert not la.verify_password("wrong", h) and not la.verify_password("x", None)
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238 test key "12345678901234567890"
    assert la.totp_now(secret, at=59) == "287082"
    assert la.verify_totp(secret, "287082", None, at=59) == 1
    assert la.verify_totp(secret, "287082", 1, at=59) is None  # replay


@pytest.fixture
def local(monkeypatch):
    monkeypatch.setattr(get_settings(), "auth_mode", "local")
    monkeypatch.setattr(get_settings(), "require_admin_2fa", False)
    monkeypatch.setattr(la, "per_account", la.Throttle(5, 900))
    monkeypatch.setattr(la, "per_ip", la.Throttle(20, 900))
    with session_scope() as s:
        s.add(User(email="admin@x.test", is_admin=True, password_hash=la.hash_password("admin-password-1")))
        s.add(User(email="user@x.test", password_hash=la.hash_password("user-password-12")))
    return create_app


def client(app_factory):
    return TestClient(app_factory(), follow_redirects=False)


def login(c, email, pw, totp=None):
    tok = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)
    data = {"csrf": tok, "email": email, "password": pw}
    if totp:
        data["totp"] = totp
    return c.post("/login", data=data)


def csrf(c):
    return re.search(r'"X-CSRF-Token": "([^"]+)"', c.get("/me").text).group(1)


def test_login_flow_and_throttle(local):
    c = client(local)
    assert c.get("/").status_code == 303 and c.get("/").headers["location"] == "/login"
    assert login(c, "admin@x.test", "nope").status_code == 401
    r = login(c, "admin@x.test", "admin-password-1")
    assert r.status_code == 303 and c.get("/").status_code == 200

    c2 = client(local)
    for _ in range(5):
        assert login(c2, "user@x.test", "falsch").status_code == 401
    assert login(c2, "user@x.test", "user-password-12").status_code == 429  # locked even with right pw


def test_totp_setup_login_and_replay(local):
    c = client(local)
    login(c, "user@x.test", "user-password-12")
    h = {"X-CSRF-Token": csrf(c), "HX-Request": "true"}
    r = c.post("/me/totp/start", headers=h)
    assert "<svg" in r.text
    secret = re.search(r'<code class="addr">([A-Z2-7]+)</code>', r.text).group(1)
    assert c.post("/me/totp/confirm", data={"code": la.totp_now(secret)}, headers=h).headers["HX-Redirect"] == "/me"

    c2 = client(local)
    r = login(c2, "user@x.test", "user-password-12")
    assert r.status_code == 200 and 'name="totp"' in r.text  # second step asked
    assert login(c2, "user@x.test", "user-password-12", la.totp_now(secret)).status_code == 401  # step already used
    nxt = la.totp_now(secret, time.time() + 30)
    assert login(c2, "user@x.test", "user-password-12", nxt).status_code == 303
    assert login(client(local), "user@x.test", "user-password-12", nxt).status_code == 401  # replay


def test_password_change_ends_other_sessions(local):
    a, b = client(local), client(local)
    login(a, "user@x.test", "user-password-12")
    login(b, "user@x.test", "user-password-12")
    h = {"X-CSRF-Token": csrf(a), "HX-Request": "true"}
    r = a.post("/me/password", data={"current": "user-password-12", "new": "kurz", "repeat": "kurz"}, headers=h)
    assert "mindestens" in r.text
    r = a.post("/me/password", data={"current": "user-password-12", "new": "a-much-better-one", "repeat": "a-much-better-one"},
               headers=h)
    assert "geändert" in r.text
    assert a.get("/").status_code == 200  # own session continues, same CSRF token works
    assert a.post("/aliases", data={"domain": "x", "local_part": "y"}, headers=h).status_code != 403
    assert b.get("/").status_code == 303  # other session logged out


def test_user_admin(local):
    a = client(local)
    login(a, "admin@x.test", "admin-password-1")
    tok = csrf(a)
    r = a.post("/users", data={"csrf": tok, "email": "new@x.test", "name": "Neu"})
    pw = re.search(r'font-size:1.3rem"><code class="addr">([^<]+)</code>', r.text).group(1)
    assert login(client(local), "new@x.test", pw).status_code == 303

    u = client(local)
    login(u, "user@x.test", "user-password-12")
    assert u.get("/users").status_code == 403
    assert u.post("/users", data={"csrf": csrf(u), "email": "evil@x.test"}).status_code == 403
