import email
from email.message import EmailMessage
from email.policy import SMTP, default

import dkim
from sqlalchemy import select

from aliasd.db import session_scope
from aliasd.mail import dkim_util
from aliasd.mail.handler import AliasHandler
from aliasd.models import Alias, Contact, EmailLog, Mailbox

from conftest import KEY, dnsfunc


def make(frm, to, subject="Hallo", body="Text", cc=None, extra=None):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = to
    if cc:
        m["Cc"] = cc
    m["Subject"] = subject
    m["Message-ID"] = "<orig-123@shop.example>"
    for k, v in (extra or {}).items():
        m[k] = v
    m.set_content(body)
    return m.as_bytes(policy=SMTP)


def signed(raw: bytes, domain: str) -> bytes:
    return dkim.sign(raw, b"sel", domain.encode(), KEY.read_bytes(), include_headers=[b"From", b"To", b"Subject"]) + raw


def parse(b):
    return email.message_from_bytes(b, policy=default)


def test_forward_creates_reverse_alias(world, outbox):
    h = AliasHandler(sender=outbox, dnsfunc=dnsfunc)
    raw = make('"Shop Inc" <news@shop.example>', world["alias"], cc="other@else.example",
               extra={"Reply-To": "support@shop.example", "List-Unsubscribe": "<mailto:unsub@shop.example?subject=x>"})
    assert h.process("bounce@shop.example", world["alias"], raw).startswith("250")

    env_from, rcpt, data = outbox[0]
    assert rcpt == "me@mailbox.test"
    assert env_from.startswith("bounces+f") and env_from.endswith("@reply.test")
    out = parse(data)
    frm = out["From"].addresses[0]
    assert frm.addr_spec.startswith("ra+") and frm.addr_spec.endswith("@reply.test")
    assert "news at shop.example" in frm.display_name
    assert out["Reply-To"].addresses[0].addr_spec.startswith("ra+")
    assert out["Cc"].addresses[0].addr_spec.startswith("ra+")
    assert world["alias"] in str(out["To"])
    assert "mailto:ra+" in str(out["List-Unsubscribe"])
    assert out["X-Aliasd-Loop"] == "mx.test"
    # our DKIM signature verifies
    assert dkim_util.verified_domains(data, dnsfunc) == {"reply.test"}

    with session_scope() as s:
        assert len(s.scalars(select(Contact)).all()) == 4  # news, support, other, unsub
        assert s.scalar(select(EmailLog.kind)) == "forward"


def test_reply_hides_mailbox(world, outbox):
    h = AliasHandler(sender=outbox, dnsfunc=dnsfunc)
    h.process("x@shop.example", world["alias"], make("Shop <news@shop.example>", world["alias"]))
    ra = parse(outbox[0][2])["From"].addresses[0].addr_spec

    reply = make(
        "Me <me@mailbox.test>", f"Shop <{ra}>", subject="Re: Hallo",
        body=f"Danke!\n\nAm Montag schrieb Shop <{ra}>:\n> Text\nGruss me@mailbox.test",
        extra={"In-Reply-To": "<orig-123@shop.example>", "X-Originating-IP": "1.2.3.4",
               "Received": "from laptop (1.2.3.4)", "Autocrypt": "addr=me@mailbox.test; keydata=AAA"},
    )
    status = h.process("me@mailbox.test", ra, signed(reply, "mailbox.test"))
    assert status.startswith("250"), status

    env_from, rcpt, data = outbox[1]
    assert (env_from, rcpt) == (world["alias"], "news@shop.example")
    assert b"mailbox.test" not in data and b"1.2.3.4" not in data
    out = parse(data)
    assert out["From"].addresses[0].addr_spec == world["alias"]
    assert out["To"].addresses[0].addr_spec == "news@shop.example"
    assert out["In-Reply-To"] == "<orig-123@shop.example>"  # threading kept
    assert out["Message-ID"].endswith("@alias.test>")
    for hdr in ("X-Originating-IP", "Received", "Autocrypt", "Reply-To"):
        assert out[hdr] is None
    body = out.get_content()
    assert ra not in body and "news@shop.example" in body
    assert "me@mailbox.test" not in body and world["alias"] in body
    assert dkim_util.verified_domains(data, dnsfunc) == {"alias.test"}


def test_reply_spoof_rejected(world, outbox):
    h = AliasHandler(sender=outbox, dnsfunc=dnsfunc)
    h.process("x@shop.example", world["alias"], make("news@shop.example", world["alias"]))
    ra = parse(outbox[0][2])["From"].addresses[0].addr_spec

    # wrong sender / no DKIM (spoofed From) / DKIM of foreign domain:
    # accepted (no backscatter) but dropped and logged
    assert h.process("evil@x.example", ra, signed(make("evil@x.example", ra), "x.example")).startswith("250")
    assert h.process("me@mailbox.test", ra, make("me@mailbox.test", ra)).startswith("250")
    assert h.process("me@mailbox.test", ra, signed(make("me@mailbox.test", ra), "evil.example")).startswith("250")
    assert len(outbox) == 1
    with session_scope() as s:
        assert len(s.scalars(select(EmailLog).where(EmailLog.kind == "refused")).all()) == 3


def test_disabled_blocked_unknown(world, outbox):
    h = AliasHandler(sender=outbox, dnsfunc=dnsfunc)
    assert h.process("a@b.example", "nope@alias.test", make("a@b.example", "nope@alias.test")).startswith("550")

    h.process("a@b.example", world["alias"], make("spam@b.example", world["alias"]))
    with session_scope() as s:
        s.scalar(select(Contact)).blocked = True
    assert h.process("a@b.example", world["alias"], make("spam@b.example", world["alias"])).startswith("250")
    assert len(outbox) == 1  # dropped silently

    with session_scope() as s:
        s.scalar(select(Alias)).enabled = False
    assert h.process("a@b.example", world["alias"], make("x@b.example", world["alias"])).startswith("550")


def test_loop_and_bounce(world, outbox):
    h = AliasHandler(sender=outbox, dnsfunc=dnsfunc)
    raw = make("a@b.example", world["alias"], extra={"X-Aliasd-Loop": "mx.test"})
    raw = b"X-Aliasd-Loop: mx.test\r\n" + raw
    assert h.process("a@b.example", world["alias"], raw).startswith("554")
    assert h.process("", "bounces+f1@reply.test", make("MAILER-DAEMON@x", "bounces+f1@reply.test", subject="Undelivered")).startswith("250")
    with session_scope() as s:
        assert s.scalar(select(EmailLog).where(EmailLog.kind == "bounce")).alias_id == 1


PUBKEY = None


def _gen_key():
    import tempfile

    import gnupg

    home = tempfile.mkdtemp()
    gpg = gnupg.GPG(gnupghome=home)
    key = gpg.gen_key(gpg.gen_key_input(name_email="me@mailbox.test", passphrase="pw", key_type="RSA", key_length=2048))
    return gpg, str(key), gpg.export_keys(str(key))


def test_pgp_forward(world, outbox):
    gpg, fp, pub = _gen_key()
    with session_scope() as s:
        mb = s.scalar(select(Mailbox))
        mb.pgp_public_key, mb.pgp_enabled = pub, True
    h = AliasHandler(sender=outbox, dnsfunc=dnsfunc)
    assert h.process("x@shop.example", world["alias"], make("news@shop.example", world["alias"], body="geheim 42")).startswith("250")
    out = parse(outbox[0][2])
    assert out.get_content_type() == "multipart/encrypted"
    assert out["Subject"] == "Hallo" and out["From"].addresses[0].addr_spec.startswith("ra+")
    assert b"geheim 42" not in outbox[0][2]
    armored = out.get_payload()[1].get_payload()
    dec = gpg.decrypt(armored, passphrase="pw")
    assert dec.ok and "geheim 42" in str(dec)


def test_tempfail_logs_reason(world, caplog):
    def broken_relay(*a):
        raise ConnectionRefusedError(111, "Connection refused")

    h = AliasHandler(sender=broken_relay, dnsfunc=dnsfunc)
    with caplog.at_level("ERROR", logger="aliasd.smtp"):
        assert h.process("a@b.example", world["alias"], make("a@b.example", world["alias"])).startswith("451")
    assert "ConnectionRefusedError" in caplog.records[0].getMessage()
