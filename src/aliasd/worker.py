"""Background jobs: Cloudflare DNS reconcile + certificate renewal."""

import logging
import time

from .certs import ensure_certificate
from .config import get_settings
from .db import session_scope
from .dns import reconcile_all

log = logging.getLogger("aliasd.worker")
CERT_INTERVAL = 12 * 3600


def run_once_dns() -> None:
    with session_scope() as s:
        for r in reconcile_all(s):
            changes = [a for a in r.actions if a["action"] != "ok"]
            if changes or r.errors:
                log.info("DNS %s: %d Änderungen, %d Fehler", r.domain, len(changes), len(r.errors))
            for a in changes:
                log.info("  %s %s %s %s", a["action"], a["type"], a["name"], a["detail"][:120])
            for e in r.errors:
                log.warning("  %s", e)


def run() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    st = get_settings()
    if not st.cf_api_token:
        log.info("kein ALIASD_CF_API_TOKEN - DNS/ACME-Automatik aus, Worker schläft")
    next_dns = next_cert = 0.0
    while True:
        now = time.monotonic()
        if st.cf_api_token and now >= next_dns:
            try:
                run_once_dns()
            except Exception:
                log.exception("DNS reconcile failed")
            next_dns = now + st.dns_reconcile_interval
        if st.cf_api_token and st.acme_email and now >= next_cert:
            try:
                msg = ensure_certificate()
                log.info(msg)
                next_cert = now + CERT_INTERVAL
                if "erneuert" in msg and (st.dane or st.dnssec):
                    run_once_dns()  # publish TLSA for the (new) certificate right away
            except Exception:
                log.exception("certificate renewal failed, retry in 1h")
                next_cert = now + 3600
        time.sleep(30)
