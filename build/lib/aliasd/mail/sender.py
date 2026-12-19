import smtplib

from ..config import get_settings


def send_mail(envelope_from: str, rcpt: str, data: bytes) -> None:
    """Re-inject a message into Postfix (dedicated smtpd without content filter)."""
    st = get_settings()
    opts = []
    if not (envelope_from + rcpt).isascii():
        opts.append("SMTPUTF8")
    with smtplib.SMTP(st.relay_host, st.relay_port, timeout=60) as s:
        s.sendmail(envelope_from, [rcpt], data, mail_options=opts)
