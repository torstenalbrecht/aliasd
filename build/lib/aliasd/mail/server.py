import logging
import signal
import threading

from aiosmtpd.controller import Controller

from ..config import get_settings
from .handler import AliasHandler


def run() -> None:
    st = get_settings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    controller = Controller(
        AliasHandler(),
        hostname=st.smtp_listen_host,
        port=st.smtp_listen_port,
        data_size_limit=st.max_message_size,
        decode_data=False,
        ident="aliasd",
    )
    controller.start()
    logging.getLogger("aliasd.smtp").info("listening on %s:%s", st.smtp_listen_host, st.smtp_listen_port)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    stop.wait()
    controller.stop()
