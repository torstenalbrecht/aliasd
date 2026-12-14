from pathlib import Path

import pytest

from aliasd import mailcrypt, mailstack
from aliasd.config import get_settings


@pytest.fixture
def st(monkeypatch, tmp_path):
    s = get_settings()
    monkeypatch.setattr(s, "data_dir", str(tmp_path))
    return s


def test_outbound_dane_only_without_smarthost(st, monkeypatch, tmp_path):
    monkeypatch.delenv("POSTFIX_RELAYHOST", raising=False)
    conf = mailstack.postfix_main(tmp_path)
    assert conf["smtp_tls_security_level"] == "dane" and conf["smtp_dns_support_level"] == "dnssec"
    monkeypatch.setenv("POSTFIX_RELAYHOST", "[smtp.example.net]:587")
    conf = mailstack.postfix_main(tmp_path)
    assert conf["smtp_tls_security_level"] == "may" and "smtp_dns_support_level" not in conf
    monkeypatch.delenv("POSTFIX_RELAYHOST")
    monkeypatch.setattr(st, "outbound_dane", False)
    assert mailstack.postfix_main(tmp_path)["smtp_tls_security_level"] == "may"


def test_unbound_forwards_docker_names(st, monkeypatch, tmp_path):
    monkeypatch.setattr(st, "database_url", "postgresql+psycopg://aliasd:pw@db:5432/aliasd")
    monkeypatch.setattr(st, "redis_host", "redis")
    monkeypatch.setattr(st, "internal_hosts", "stalwart, 10.1.2.3, ,localhost")
    resolv = tmp_path / "resolv.conf.docker"
    resolv.write_text("nameserver 127.0.0.11\nsearch .\noptions ndots:0\n")
    conf = mailstack.unbound_conf(resolv)
    assert "interface: 127.0.0.1@5353" in conf and "interface: 127.0.0.1@53" in conf
    for name in ("db", "redis", "stalwart", "host.docker.internal"):
        assert f'name: "{name}."' in conf and f'domain-insecure: "{name}."' in conf
    assert "10.1.2.3" not in conf and '"localhost."' not in conf
    assert conf.count("forward-addr: 127.0.0.11") == 4
    monkeypatch.setattr(st, "outbound_dane", False)
    conf = mailstack.unbound_conf(resolv)
    assert "@53\n" not in conf and "forward-zone" not in conf


def test_mail_crypt_key_and_dovecot_conf(st, monkeypatch, tmp_path):
    assert "mail_crypt_global" not in mailstack.dovecot_conf(tmp_path)
    monkeypatch.setattr(st, "mail_crypt", True)
    assert mailstack.ensure_mail_crypt_key() is True
    assert mailstack.ensure_mail_crypt_key() is False  # never replaced
    d = tmp_path / "mail-crypt"
    assert (d / "private.pem").stat().st_mode & 0o777 == 0o600
    assert b"BEGIN PRIVATE KEY" in (d / "private.pem").read_bytes()
    assert b"BEGIN PUBLIC KEY" in (d / "public.pem").read_bytes()
    conf = mailstack.dovecot_conf(tmp_path)
    assert "mail_plugins = $mail_plugins quota mail_crypt" in conf
    assert f"mail_crypt_global_private_key = <{d}/private.pem" in conf
    assert "mail_crypt_save_version = 2" in conf


def make_maildir(root: Path, msgs: dict[str, bytes]):
    for rel, data in msgs.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


def test_count_and_refuse_without_setting(st, monkeypatch):
    md = mailcrypt.maildir_of("a@example.com")
    make_maildir(md, {"cur/1": b"CRYPTED\x03...", "new/2": b"From: x\n\nhi", ".Sent/cur/3": b"Subject: y\n\n",
                      "tmp/4": b"ignored"})
    assert mailcrypt.count(md) == (3, 2)
    with pytest.raises(RuntimeError, match="ALIASD_MAIL_CRYPT"):
        mailcrypt.encrypt_account("a@example.com")


def test_encrypt_account_swaps_and_verifies(st, monkeypatch):
    """doveadm is faked: sync writes 'encrypted' copies, like Dovecot would."""
    monkeypatch.setattr(st, "mail_crypt", True)
    md = mailcrypt.maildir_of("a@example.com")
    make_maildir(md, {"cur/1": b"plain one", ".Sent/cur/2": b"plain two"})
    calls = []

    class P:
        returncode, stdout, stderr = 0, "", ""

    def run(cmd, **kw):
        calls.append(cmd)
        if "sync" in cmd:
            target = Path(cmd[-1].split(":", 1)[1])
            if "-R" in cmd:  # catch-up: copy what is in target but missing locally
                src, dst = target, md
            else:
                src, dst = md, target
            for f in mailcrypt._messages(src):
                out = dst / f.relative_to(src)
                if not out.exists():
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(b"CRYPTED" + f.read_bytes())
        if cmd[:2] == ["doveadm", "kick"]:
            make_maildir(md, {"new/3": b"arrived during the swap"})
        return P()

    msg = mailcrypt.encrypt_account("a@example.com", run=run)
    assert "3 Mails verschlüsselt" in msg
    assert mailcrypt.count(md) == (3, 0)
    assert not md.with_name("Maildir.plain").exists() and not md.with_name("Maildir.enc").exists()
    assert any(c[:3] == ["doveadm", "quota", "recalc"] for c in calls)
    assert all("maildir_copy_with_hardlinks=no" in c for c in calls if "sync" in c)
    assert mailcrypt.encrypt_account("a@example.com", run=run).startswith("bereits verschlüsselt")


def test_incomplete_copy_changes_nothing(st, monkeypatch):
    monkeypatch.setattr(st, "mail_crypt", True)
    md = mailcrypt.maildir_of("b@example.com")
    make_maildir(md, {"cur/1": b"plain", "cur/2": b"plain"})

    class P:
        returncode, stdout, stderr = 0, "", ""

    def run(cmd, **kw):
        if "sync" in cmd:
            make_maildir(Path(cmd[-1].split(":", 1)[1]), {"cur/1": b"CRYPTEDx"})  # one message lost
        return P()

    with pytest.raises(RuntimeError, match="unvollständig"):
        mailcrypt.encrypt_account("b@example.com", run=run)
    assert mailcrypt.count(md) == (2, 2) and not md.with_name("Maildir.enc").exists()
