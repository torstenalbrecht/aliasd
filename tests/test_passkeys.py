import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from aliasd import localauth as la
from aliasd.config import get_settings
from aliasd.db import session_scope
from aliasd.models import User, WebAuthnCredential
from aliasd.web.app import create_app

from softauthn import SoftAuthenticator

ORIGIN = "https://alias.example.test"


@pytest.fixture
def local(monkeypatch):
    st = get_settings()
    monkeypatch.setattr(st, "auth_mode", "local")
    monkeypatch.setattr(st, "base_url", ORIGIN)
    monkeypatch.setattr(st, "require_admin_2fa", True)
    monkeypatch.setattr(la, "per_account", la.Throttle(5, 900))
    monkeypatch.setattr(la, "per_ip", la.Throttle(20, 900))
    with session_scope() as s:
        s.add(User(email="admin@x.test", is_admin=True, password_hash=la.hash_password("admin-password-1")))


def client():
    return TestClient(create_app(), base_url=ORIGIN, follow_redirects=False)


def login_pw(c, email="admin@x.test", pw="admin-password-1"):
    tok = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)
    return c.post("/login", data={"csrf": tok, "email": email, "password": pw}), tok


def csrf_me(c):
    return re.search(r'"X-CSRF-Token": "([^"]+)"', c.get("/me").text).group(1)


def test_admin_2fa_required_then_passkey_flow(local):
    c = client()
    assert login_pw(c)[0].status_code == 303
    r = c.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/me?setup=2fa"  # forced to set up 2FA
    assert "zweiten Faktor" in c.get("/me?setup=2fa").text
    h = {"X-CSRF-Token": csrf_me(c)}

    # register a passkey
    auth = SoftAuthenticator(ORIGIN, "alias.example.test")
    opts = c.post("/me/passkeys/options", headers=h).json()
    assert opts["rp"]["id"] == "alias.example.test" and opts["authenticatorSelection"]["userVerification"] == "required"
    r = c.post("/me/passkeys", json={"name": "YubiKey", "credential": auth.create(opts)}, headers=h)
    assert r.status_code == 200, r.text
    assert c.get("/").status_code == 200  # 2FA satisfied

    # password alone is no longer enough (passkey without TOTP)
    c2 = client()
    r, tok = login_pw(c2)
    assert r.status_code == 401 and "Passkey" in r.text

    # passkey login
    opts = c2.post("/login/passkey/options", headers={"X-CSRF-Token": tok}).json()
    r = c2.post("/login/passkey", json={"credential": auth.get(opts)}, headers={"X-CSRF-Token": tok})
    assert r.status_code == 200 and r.json()["redirect"] == "/"
    assert c2.get("/").status_code == 200
    with session_scope() as s:
        pk = s.scalar(select(WebAuthnCredential))
        assert pk.sign_count == 1 and pk.last_used_at is not None and pk.name == "YubiKey"


def test_passkey_rejections(local):
    c = client()
    login_pw(c)
    h = {"X-CSRF-Token": csrf_me(c)}
    auth = SoftAuthenticator(ORIGIN, "alias.example.test")
    c.post("/me/passkeys", json={"name": "k", "credential": auth.create(c.post("/me/passkeys/options", headers=h).json())},
           headers=h)

    c2 = client()
    tok = re.search(r'name="csrf" value="([^"]+)"', c2.get("/login").text).group(1)
    H = {"X-CSRF-Token": tok}
    # phishing site: same key, wrong origin
    opts = c2.post("/login/passkey/options", headers=H).json()
    r = c2.post("/login/passkey", json={"credential": auth.get(opts, origin="https://alias-example.evil")}, headers=H)
    assert r.status_code == 401
    # replayed challenge (options consumed above)
    r = c2.post("/login/passkey", json={"credential": auth.get(opts)}, headers=H)
    assert r.status_code == 400
    # without user verification (no PIN)
    noauth = SoftAuthenticator(ORIGIN, "alias.example.test", user_verified=False)
    noauth.cred_id, noauth.key, noauth.count = auth.cred_id, auth.key, auth.count + 5
    opts = c2.post("/login/passkey/options", headers=H).json()
    assert c2.post("/login/passkey", json={"credential": noauth.get(opts)}, headers=H).status_code == 401
    # no CSRF token
    assert c2.post("/login/passkey/options").status_code == 403


def test_reset_2fa_removes_passkeys(local):
    from aliasd.web import userauth  # noqa: F401  (route exists)

    c = client()
    login_pw(c)
    h = {"X-CSRF-Token": csrf_me(c)}
    auth = SoftAuthenticator(ORIGIN, "alias.example.test")
    c.post("/me/passkeys", json={"name": "k", "credential": auth.create(c.post("/me/passkeys/options", headers=h).json())},
           headers=h)
    with session_scope() as s:
        u = s.scalar(select(User))
        u.passkeys.clear()
    with session_scope() as s:
        assert s.scalar(select(WebAuthnCredential)) is None
