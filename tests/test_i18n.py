import json
import re
import string
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aliasd import i18n
from aliasd.catalog_en import EN
from aliasd.web.app import create_app

SRC = Path(__file__).parents[1] / "src" / "aliasd"


def msgids() -> dict[str, str]:
    out = subprocess.run([sys.executable, str(Path(__file__).with_name("i18n_extract.py")), str(SRC)],
                         capture_output=True, text=True, check=True).stdout
    return dict(json.loads(line) for line in out.splitlines() if line)


def fields(s: str) -> set[str]:
    return {f for _, f, _, _ in string.Formatter().parse(s) if f}


def test_every_text_has_an_english_translation():
    ids = msgids()
    assert len(ids) > 200
    missing = {k: v for k, v in ids.items() if k not in EN}
    assert not missing, missing


def test_placeholders_match():
    for de, en in EN.items():
        assert fields(de) == fields(en), de


def test_no_leftover_entries():
    unused = set(EN) - set(msgids())
    assert not unused, unused


@pytest.mark.parametrize("cookie,accept,default,want", [
    (None, None, "auto", "de"),
    (None, "en-US,en;q=0.9,de;q=0.8", "auto", "en"),
    (None, "de-DE,de;q=0.9,en;q=0.8", "auto", "de"),
    (None, "fr-FR,fr;q=0.9", "auto", "en"),
    (None, "fr,de;q=0.5,en;q=0.4", "auto", "de"),
    ("de", "en", "auto", "de"),
    ("xx", "en", "auto", "en"),
    (None, "en", "de", "de"),
    ("en", None, "de", "en"),
])
def test_negotiate(cookie, accept, default, want):
    assert i18n.negotiate(cookie, accept, default) == want


def test_gettext_formats_and_falls_back():
    tok = i18n.set_current("en")
    try:
        assert i18n._("angelegt {date}", date="x") == "created x"
        assert i18n._("nicht im Katalog {x}", x=1) == "nicht im Katalog 1"
    finally:
        i18n.reset(tok)
    assert i18n._("angelegt {date}", date="x") == "angelegt x"


@pytest.fixture
def client():
    return TestClient(create_app())


def test_ui_language_from_browser_and_switcher(world, client):
    r = client.get("/", headers={"Accept-Language": "en-GB,en;q=0.9"})
    assert r.status_code == 200
    assert '<html lang="en">' in r.text and ">Destination mailboxes<" in r.text and "Create alias" in r.text
    r = client.get("/", headers={"Accept-Language": "de"})
    assert ">Ziel-Postfächer<" in r.text

    r = client.get("/lang/de?next=/mailboxes", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/mailboxes"
    assert "aliasd_lang=de" in r.headers["set-cookie"]
    r = client.get("/", headers={"Accept-Language": "en"})  # cookie wins
    assert '<html lang="de">' in r.text

    client.get("/lang/en")
    r = client.get("/mailboxes")
    assert "Add mailbox" in r.text and 'hreflang="de"' in r.text


def test_switcher_rejects_foreign_redirects(client):
    for bad in ("//evil.test/", "https://evil.test/", "/\\evil.test"):
        r = client.get("/lang/en", params={"next": bad}, follow_redirects=False)
        assert r.headers["location"] == "/"


def test_flash_messages_translated_and_escaped(world, client):
    client.get("/lang/en")
    page = client.get("/")
    csrf = re.search(r'"X-CSRF-Token": "([^"]+)"', page.text).group(1)
    r = client.post("/aliases", data={"domain": "<b>evil</b>.test"}, headers={"X-CSRF-Token": csrf})
    assert "You may not use the domain &lt;b&gt;evil&lt;/b&gt;.test" in r.text
    assert "<b>" not in r.text
