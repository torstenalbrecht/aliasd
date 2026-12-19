"""TLS certificate via Let's Encrypt, DNS-01 challenge through Cloudflare.

One certificate for ALIASD_HOSTNAME + ALIASD_MAIL_HOSTNAMES, used by
Postfix (25/465/587) and Dovecot (993). certbot keeps its state in
DATA_DIR/letsencrypt; the current cert is copied to DATA_DIR/tls/ and
Postfix/Dovecot are reloaded when it changed.
"""

import logging
import shutil
import subprocess
from pathlib import Path

from .config import get_settings

log = logging.getLogger("aliasd.certs")
CERT_NAME = "aliasd"


def certbot_command() -> list[str]:
    st = get_settings()
    base = Path(st.data_dir) / "letsencrypt"
    cmd = [
        "certbot", "certonly", "--non-interactive", "--agree-tos",
        "-m", st.acme_email,
        "--dns-cloudflare", "--dns-cloudflare-credentials", str(base / "cloudflare.ini"),
        "--dns-cloudflare-propagation-seconds", "30",
        "--config-dir", str(base / "config"), "--work-dir", str(base / "work"), "--logs-dir", str(base / "logs"),
        "--cert-name", CERT_NAME, "--keep-until-expiring", "--expand",
        # same key on every renewal: the DANE TLSA record (3 1 1) stays valid
        "--reuse-key",
        "--key-type", "ecdsa",
    ]
    if st.acme_staging:
        cmd.append("--staging")
    for h in st.mail_hostname_list:
        cmd += ["-d", h]
    return cmd


def _reload() -> None:
    for cmd in (["postfix", "reload"], ["doveadm", "reload"]):
        try:
            subprocess.run(cmd, check=False, capture_output=True, timeout=30)
        except FileNotFoundError:
            pass


def install_live_cert() -> bool:
    """Copy certbot's live cert to the TLS paths. True if it changed."""
    st = get_settings()
    live = Path(st.data_dir) / "letsencrypt" / "config" / "live" / CERT_NAME
    src_cert, src_key = live / "fullchain.pem", live / "privkey.pem"
    if not src_cert.exists():
        return False
    dst_cert, dst_key = Path(st.tls_cert), Path(st.tls_key)
    if dst_cert.exists() and dst_cert.read_bytes() == src_cert.read_bytes():
        return False
    dst_cert.parent.mkdir(parents=True, exist_ok=True)
    for src, dst, mode in ((src_key, dst_key, 0o600), (src_cert, dst_cert, 0o644)):
        tmp = dst.with_suffix(".tmp")
        shutil.copyfile(src, tmp)
        tmp.chmod(mode)
        tmp.replace(dst)
    return True


def ensure_certificate(run=subprocess.run, reload=True) -> str:
    st = get_settings()
    if not (st.cf_api_token and st.acme_email):
        return "ACME nicht konfiguriert (ALIASD_CF_API_TOKEN + ALIASD_ACME_EMAIL)"
    base = Path(st.data_dir) / "letsencrypt"
    base.mkdir(parents=True, exist_ok=True)
    ini = base / "cloudflare.ini"
    ini.write_text(f"dns_cloudflare_api_token = {st.cf_api_token}\n")
    ini.chmod(0o600)
    proc = run(certbot_command(), capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"certbot failed: {(proc.stderr or proc.stdout)[-800:]}")
    changed = install_live_cert()
    if changed and reload:
        _reload()
    msg = f"Zertifikat {'erneuert/installiert' if changed else 'aktuell'}: {', '.join(st.mail_hostname_list)}"
    log.info(msg)
    return msg
