import hashlib
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from aliasd.db import session_scope
from aliasd.models import Account, AppPassword, Domain, Mailbox, User
from aliasd.services import AliasError, add_account_address, create_account, create_alias, create_app_password
from aliasd.web.app import create_app


@pytest.fixture
def admin_world():
    with session_scope() as s:
        u = User(email="t@owner.test", is_admin=True)
        s.add(u)
        s.add_all([Domain(domain="np.test", is_mail_domain=True), Domain(domain="alias.test")])
    return TestClient(create_app())


def csrf(client):
    return re.search(r'"X-CSRF-Token": "([^"]+)"', client.get("/").text).group(1)


def test_account_rules(admin_world):
    with session_scope() as s:
        u = s.scalar(select(User))
        acc = create_account(s, u, "toddi", "np.test")
        # account is a verified alias target automatically
        assert s.scalar(select(Mailbox).where(Mailbox.email == "toddi@np.test")).verified
        with pytest.raises(AliasError):
            create_account(s, u, "toddi", "np.test")  # taken
        with pytest.raises(AliasError):
            create_account(s, u, "x", "alias.test")  # not a mail domain
        add_account_address(s, acc, "info@np.test")
        with pytest.raises(AliasError):
            create_alias(s, u, domain="np.test", local_part="info")  # taken by account address
        _, raw = create_app_password(s, acc, "phone")
        assert re.fullmatch(r"([a-z2-9]{4}-){4}[a-z2-9]{4}", raw)
        # hash matches what Dovecot computes: encode(sha256(convert_to(pw,'UTF8')),'hex')
        assert s.scalar(select(AppPassword.hash)) == hashlib.sha256(raw.encode()).hexdigest()


def test_account_ui_and_clientconfig(admin_world):
    c = admin_world
    h = {"X-CSRF-Token": csrf(c), "HX-Request": "true"}
    r = c.post("/accounts", data={"local": "toddi", "domain": "np.test", "name": "Toddi", "quota_mb": "2048"}, headers=h)
    assert r.headers.get("HX-Redirect", "").startswith("/accounts/")
    acc_id = int(r.headers["HX-Redirect"].rsplit("/", 1)[1])
    r = c.post(f"/accounts/{acc_id}/app-passwords", data={"name": "iPhone", "csrf": h["X-CSRF-Token"]})
    assert re.search(r"([a-z2-9]{4}-){4}[a-z2-9]{4}", r.text)
    assert c.post(f"/accounts/{acc_id}/addresses", data={"email": "kontakt@np.test"}, headers=h).headers["HX-Redirect"]
    assert "kontakt@np.test" in c.get("/accounts").text
    assert c.get("/domains").status_code == 200

    tb = c.get("/mail/config-v1.1.xml", params={"emailaddress": "toddi@np.test"})
    assert tb.status_code == 200 and "<port>993</port>" in tb.text and "mx.test" in tb.text
    assert c.get("/mail/config-v1.1.xml", params={"emailaddress": "x@unknown.test"}).status_code == 404
    ol = c.post("/autodiscover/autodiscover.xml",
                content="<Autodiscover><Request><EMailAddress>toddi@np.test</EMailAddress></Request></Autodiscover>")
    assert "<Server>mx.test</Server>" in ol.text and "<LoginName>toddi@np.test</LoginName>" in ol.text
    ap = c.get("/apple.mobileconfig", params={"email": "toddi@np.test"})
    assert ap.headers["content-type"].startswith("application/x-apple-aspen-config") and b"EmailTypeIMAP" in ap.content
    sts = c.get("/.well-known/mta-sts.txt", headers={"Host": "mta-sts.np.test"})
    assert sts.text.startswith("version: STSv1\nmode: testing\nmx: mx.test")
    assert c.get("/.well-known/mta-sts.txt", headers={"Host": "mta-sts.evil.test"}).status_code == 404

    assert c.delete(f"/accounts/{acc_id}", headers=h).headers["HX-Redirect"] == "/accounts"
    with session_scope() as s:
        assert s.scalar(select(Account)) is None


def test_non_admin_cannot_create_accounts(admin_world):
    with session_scope() as s:
        s.scalar(select(User)).is_admin = False
    c = admin_world
    r = c.post("/accounts", data={"local": "x", "domain": "np.test"}, headers={"X-CSRF-Token": csrf(c)})
    assert r.status_code == 403


def test_delete_domain(admin_world):
    from aliasd.models import Contact, DeletedAlias
    from aliasd.services import create_alias, delete_domain, get_or_create_contact

    with session_scope() as s:
        u = s.scalar(select(User))
        create_account(s, u, "toddi", "np.test")
        a = create_alias(s, u, domain="alias.test", local_part="shop")
        s.add(Domain(domain="reply.test", is_alias_domain=False))
        s.add(Domain(domain="empty.test"))
        s.flush()
        get_or_create_contact(s, a, "x@ext.example")  # ra+... on reply_domain (reply.test)

    with session_scope() as s:
        dom = lambda n: s.scalar(select(Domain).where(Domain.domain == n))  # noqa: E731
        assert delete_domain(s, dom("empty.test")) == {}
        assert delete_domain(s, dom("np.test")) == {"accounts": 1}
        assert delete_domain(s, dom("alias.test")) == {"aliases": 1}
        assert delete_domain(s, dom("reply.test")) == {"reverse_aliases": 1}
        assert delete_domain(s, dom("alias.test"), with_aliases=True) == {}
    with session_scope() as s:
        assert {d.domain for d in s.scalars(select(Domain))} == {"np.test", "reply.test"}
        assert s.scalar(select(DeletedAlias.email)) == "shop@alias.test"
        assert s.scalar(select(Contact)) is None  # contacts went with the alias

    c = admin_world
    h = {"X-CSRF-Token": csrf(c), "HX-Request": "true"}
    with session_scope() as s:
        np_id = s.scalar(select(Domain.id).where(Domain.domain == "np.test"))
    r = c.post(f"/domains/{np_id}/delete", headers=h)
    assert "1 Konten" in r.text and r.headers["HX-Retarget"] == "#flash"
