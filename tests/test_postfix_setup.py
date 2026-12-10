from pathlib import Path

from aliasd import postfix_setup


def test_generated_config(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("POSTFIX_SPF_CHECK", "true")
    monkeypatch.setenv("POSTFIX_RELAYHOST", "[smtp.example.com]:587")
    monkeypatch.setenv("POSTFIX_RELAYHOST_AUTH", "user:secret")
    calls = []
    postfix_setup.apply(tmp_path, run=lambda args, check: calls.append(args))

    rr = (tmp_path / "aliasd" / "relay-recipients.cf").read_text()
    assert "AND enabled = true" in rr and "LIKE 'bounces+%%'" in rr
    assert "aliasd:[127.0.0.1]:20381" in (tmp_path / "aliasd" / "transport-maps.cf").read_text()
    assert (tmp_path / "aliasd" / "sasl_passwd").read_text() == "[smtp.example.com]:587 user:secret\n"

    main = next(c for c in calls if "-e" in c)
    assert "aliasd_destination_recipient_limit=1" in main
    assert any(a.startswith("smtpd_recipient_restrictions=") and "policyd-spf" in a for a in main)
    assert "relayhost=[smtp.example.com]:587" in main and "smtp_tls_security_level=encrypt" in main
    assert ["postconf", "-c", str(tmp_path), "-F", "*/*/chroot = n"] in calls
