import json

import httpx
import pytest
from sqlalchemy import select

from aliasd.db import session_scope
from aliasd.importer.stalwart import StalwartAPI, StalwartAPIError, doveadm_command, import_accounts
from aliasd.models import Account, AccountAddress, Domain

TODDI = {"type": "individual", "name": "toddi", "description": "Toddi", "quota": 5 * 1024**3,
         "emails": ["Toddi@np.test", "info@np.test", "kontakt@other.test"]}


def api_v010(req: httpx.Request):
    """v0.10 and older: /api/domain, principal list = names, details per principal"""
    if req.url.path == "/api/domain":
        return httpx.Response(200, json={"data": {"items": ["np.test"], "total": 1}})
    if req.url.path == "/api/principal":
        return httpx.Response(200, json={"data": {"items": ["anna"], "total": 1}})  # ignores types=
    if req.url.path == "/api/principal/anna":
        return httpx.Response(200, json={"data": {"type": "individual", "name": "anna", "emails": ["anna@np.test"]}})
    return httpx.Response(404)


def api_v011(req: httpx.Request):
    """v0.11 - v0.15: domains are principals, /api/domain gone"""
    if req.url.path == "/api/principal":
        if req.url.params.get("types") == "domain":
            items = [{"type": "domain", "name": "np.test"}, {"type": "domain", "name": "other.test"}]
        else:
            items = [TODDI, {"type": "individual", "name": "nomail", "emails": []}]
        return httpx.Response(200, json={"data": {"items": items, "total": len(items)}})
    return httpx.Response(404)


def api_jmap(req: httpx.Request):
    """newest: JMAP management API only"""
    if req.url.path != "/jmap/":
        return httpx.Response(404)
    body = json.loads(req.content)
    assert "urn:stalwart:jmap" in body["using"]
    obj = body["methodCalls"][0][0].split("/")[0]
    if obj == "x:Domain":
        lst = [{"id": "d1", "name": "np.test"}, {"id": "d2", "name": "other.test"}]
    else:
        lst = [
            {"@type": "User", "id": "a1", "name": "toddi", "domainId": "d1", "emailAddress": "toddi@np.test",
             "description": "Toddi", "quotas": {"maxDiskQuota": 5 * 1024**3},
             "aliases": [{"name": "info", "domainId": "d1", "enable": True},
                         {"name": "kontakt", "domainId": "d2", "enable": True},
                         {"name": "alt", "domainId": "d1", "enable": False}]},
            {"@type": "Group", "id": "g1", "name": "team", "domainId": "d1", "emailAddress": "team@np.test"},
        ]
    return httpx.Response(200, json={"methodResponses": [[f"{obj}/query", {"ids": [x["id"] for x in lst]}, "q"],
                                                         [f"{obj}/get", {"list": lst}, "g"]]})


@pytest.mark.parametrize("handler,gen", [(api_v010, "legacy"), (api_v011, "principal"), (api_jmap, "jmap")])
def test_import_accounts(handler, gen):
    api = StalwartAPI("https://mail.old", "admin", "pw", transport=httpx.MockTransport(handler))
    assert api.generation == gen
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
        if handler is not api_v010:
            acc = s.scalar(select(Account).where(Account.email == "toddi@np.test"))
            assert acc.quota_mb == 5120 and acc.name == "Toddi"
            assert {a.email for a in s.scalars(select(AccountAddress))} == {"info@np.test", "kontakt@other.test"}
            assert s.scalar(select(Account).where(Account.email == "team@np.test")) is None  # groups skipped


def test_unknown_api():
    api = StalwartAPI("https://x", "a", "b", transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    with pytest.raises(StalwartAPIError, match="Keine bekannte Stalwart-API"):
        api.generation


def test_api_key_uses_bearer():
    seen = {}

    def handler(req):
        seen["auth"] = req.headers.get("authorization")
        return api_jmap(req)

    StalwartAPI("https://x", "", "", token="sk_abc", transport=httpx.MockTransport(handler)).domains()
    assert seen["auth"] == "Bearer sk_abc"


def test_doveadm_command():
    cmd = doveadm_command("toddi@np.test", "mail.old", "toddi@np.test", "pw", master_user="master")
    assert cmd[-6:] == ["sync", "-1", "-R", "-u", "toddi@np.test", "imapc:"]
    assert "imapc_master_user=master" in cmd and "imapc_ssl=imaps" in cmd
