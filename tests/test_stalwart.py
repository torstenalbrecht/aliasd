import httpx
import pytest
from sqlalchemy import select

from aliasd.db import session_scope
from aliasd.importer.stalwart import StalwartAPI, doveadm_command, import_accounts
from aliasd.models import Account, AccountAddress, Domain


def api_v011(req: httpx.Request):
    assert req.headers["authorization"].startswith("Basic ")
    if req.url.path == "/api/domain":
        return httpx.Response(200, json={"data": {"items": ["np.test", "other.test"], "total": 2}})
    if req.url.path == "/api/principal":
        return httpx.Response(200, json={"data": {"items": [
            {"type": "individual", "name": "toddi", "description": "Toddi", "quota": 5 * 1024**3,
             "emails": ["Toddi@np.test", "info@np.test", "kontakt@other.test"]},
            {"type": "individual", "name": "nomail", "emails": []},
        ], "total": 2}})
    raise AssertionError(req.url)


def api_v010(req: httpx.Request):
    """older Stalwart: list returns names, details per principal"""
    if req.url.path == "/api/domain":
        return httpx.Response(200, json={"data": {"items": ["np.test"], "total": 1}})
    if req.url.path == "/api/principal":
        return httpx.Response(200, json={"data": {"items": ["anna"], "total": 1}})
    if req.url.path == "/api/principal/anna":
        return httpx.Response(200, json={"data": {"type": "individual", "name": "anna", "emails": ["anna@np.test"]}})
    raise AssertionError(req.url)


@pytest.mark.parametrize("handler", [api_v011, api_v010])
def test_import_accounts(handler):
    api = StalwartAPI("https://mail.old", "admin", "pw", transport=httpx.MockTransport(handler))
    stats = import_accounts(api, "t@owner.test", dry_run=True)
    assert stats["accounts"] >= 1
    with session_scope() as s:
        assert s.scalar(select(Account)) is None

    import_accounts(api, "t@owner.test", dry_run=False)
    again = import_accounts(api, "t@owner.test", dry_run=False)
    assert again["accounts"] == 0  # idempotent
    with session_scope() as s:
        d = s.scalar(select(Domain).where(Domain.domain == "np.test"))
        assert d.is_mail_domain and d.dns_managed is False  # MX must not move yet
        if handler is api_v011:
            acc = s.scalar(select(Account).where(Account.email == "toddi@np.test"))
            assert acc.quota_mb == 5120 and acc.name == "Toddi"
            assert {a.email for a in s.scalars(select(AccountAddress))} == {"info@np.test", "kontakt@other.test"}


def test_doveadm_command():
    cmd = doveadm_command("toddi@np.test", "mail.old", "toddi@np.test", "pw", master_user="master")
    assert cmd[-6:] == ["sync", "-1", "-R", "-u", "toddi@np.test", "imapc:"]
    assert "imapc_master_user=master" in cmd and "imapc_ssl=imaps" in cmd
