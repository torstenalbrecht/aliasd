from pathlib import Path
from types import SimpleNamespace

from aliasd import certs
from aliasd.config import get_settings


def test_certbot_flow(tmp_path, monkeypatch):
    st = get_settings()
    for k, v in dict(data_dir=str(tmp_path), cf_api_token="tok", acme_email="t@example.com",
                     hostname="mx01.example.com", mail_hostnames="mail.example.com").items():
        monkeypatch.setattr(st, k, v)
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        live = tmp_path / "letsencrypt/config/live/aliasd"
        live.mkdir(parents=True, exist_ok=True)
        (live / "fullchain.pem").write_text("CERT-1")
        (live / "privkey.pem").write_text("KEY-1")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    assert "renewed" in certs.ensure_certificate(run=fake_run, reload=False)
    cmd = calls[0]
    assert cmd[:2] == ["certbot", "certonly"] and "--dns-cloudflare" in cmd and "--reuse-key" in cmd
    assert cmd[-4:] == ["-d", "mx01.example.com", "-d", "mail.example.com"]
    ini = tmp_path / "letsencrypt/cloudflare.ini"
    assert ini.read_text() == "dns_cloudflare_api_token = tok\n" and oct(ini.stat().st_mode)[-3:] == "600"
    assert Path(st.tls_cert).read_text() == "CERT-1" and oct(Path(st.tls_key).stat().st_mode)[-3:] == "600"
    assert "up to date" in certs.ensure_certificate(run=fake_run, reload=False)  # unchanged -> no reload
