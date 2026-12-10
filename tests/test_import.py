"""Import from a minimal fake SimpleLogin schema."""

import email
from email.policy import default

from sqlalchemy import create_engine, select, text

from aliasd.db import session_scope
from aliasd.importer.simplelogin import run_import
from aliasd.mail.handler import AliasHandler
from aliasd.models import Alias, Contact, DeletedAlias, Domain
from aliasd.services import user_for_api_key

from conftest import TMP, dnsfunc
from test_mail import make, signed

DDL = """
CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, name TEXT);
CREATE TABLE mailbox (id INTEGER PRIMARY KEY, user_id INT, email TEXT, verified BOOL, pgp_public_key TEXT, pgp_finger_print TEXT, disable_pgp BOOL);
CREATE TABLE alias (id INTEGER PRIMARY KEY, user_id INT, email TEXT, enabled BOOL, note TEXT, name TEXT, mailbox_id INT);
CREATE TABLE alias_mailbox (id INTEGER PRIMARY KEY, alias_id INT, mailbox_id INT);
CREATE TABLE contact (id INTEGER PRIMARY KEY, user_id INT, alias_id INT, website_email TEXT, name TEXT, reply_email TEXT, block_forward BOOL);
CREATE TABLE custom_domain (id INTEGER PRIMARY KEY, user_id INT, domain TEXT, verified BOOL);
CREATE TABLE api_key (id INTEGER PRIMARY KEY, user_id INT, code TEXT, name TEXT);
CREATE TABLE deleted_alias (id INTEGER PRIMARY KEY, email TEXT);
INSERT INTO users VALUES (1, 'T@Owner.test', 'Toddi');
INSERT INTO mailbox VALUES (1, 1, 'me@mailbox.test', 1, NULL, NULL, 0), (2, 1, 'work@mailbox.test', 1, NULL, NULL, 0);
INSERT INTO alias VALUES (1, 1, 'amazon.x1@sl.old', 1, 'Amazon', NULL, 1), (2, 1, 'hi@my.custom', 0, NULL, 'T', 1);
INSERT INTO alias_mailbox VALUES (1, 1, 2);
INSERT INTO contact VALUES (1, 1, 1, 'shop@amazon.example', 'Amazon', 'ra+oldtoken@sl.old', 0),
                           (2, 1, 1, 'spam@x.example', NULL, 'ra+spam@sl.old', 1);
INSERT INTO custom_domain VALUES (1, 1, 'my.custom', 1);
INSERT INTO api_key VALUES (1, 1, 'slkey123', 'Bitwarden');
INSERT INTO deleted_alias VALUES (1, 'gone@sl.old');
"""


def sl_dsn():
    path = TMP / "sl.db"
    path.unlink(missing_ok=True)
    eng = create_engine(f"sqlite:///{path}")
    with eng.begin() as c:
        for stmt in DDL.strip().split(";"):
            if stmt.strip():
                c.execute(text(stmt))
    return f"sqlite:///{path}"


def test_import_dry_run_then_apply(outbox):
    dsn = sl_dsn()
    stats = run_import(dsn, alias_domains=["sl.old"], reply_domains=[], dry_run=True)
    assert stats["aliases"] == 2 and stats["contacts"] == 2
    with session_scope() as s:
        assert s.scalar(select(Alias)) is None  # nothing written

    stats = run_import(dsn, alias_domains=["sl.old"], reply_domains=[], dry_run=False)
    assert stats["api_keys"] == 1 and stats["deleted_aliases"] == 1
    again = run_import(dsn, alias_domains=["sl.old"], reply_domains=[], dry_run=False)
    assert again["aliases"] == 0 and again["contacts"] == 0  # idempotent

    with session_scope() as s:
        a = s.scalar(select(Alias).where(Alias.email == "amazon.x1@sl.old"))
        assert sorted(m.email for m in a.mailboxes) == ["me@mailbox.test", "work@mailbox.test"]
        assert s.scalar(select(Domain).where(Domain.domain == "my.custom")).owner_id == a.user_id
        assert s.scalar(select(Contact).where(Contact.website_email == "spam@x.example")).blocked
        assert s.scalar(select(DeletedAlias.email)) == "gone@sl.old"
        assert user_for_api_key(s, "slkey123").email == "t@owner.test"

    # existing reverse alias keeps working after the switch
    h = AliasHandler(sender=outbox, dnsfunc=dnsfunc)
    raw = signed(make("me@mailbox.test", "ra+oldtoken@sl.old", subject="Re: Bestellung"), "mailbox.test")
    assert h.process("me@mailbox.test", "ra+oldtoken@sl.old", raw).startswith("250")
    env_from, rcpt, data = outbox[0]
    assert (env_from, rcpt) == ("amazon.x1@sl.old", "shop@amazon.example")
    assert email.message_from_bytes(data, policy=default)["From"].addresses[0].addr_spec == "amazon.x1@sl.old"
