"""End-to-end check against a running all-in-one stack (not part of pytest).

  python tests/e2e_mailstack.py <account> <app-password> [sink-dir]

Expects: account on a mail domain, an alias shop@alias.test forwarding to
the account, outbound mail relayed to a test sink that writes .eml files.
"""

import email
import imaplib
import smtplib
import ssl
import sys
import time
from email.message import EmailMessage
from email.policy import default
from pathlib import Path

ACCOUNT, PW = sys.argv[1], sys.argv[2]
SINK = Path(sys.argv[3] if len(sys.argv) > 3 else "/tmp/e2e/inbox")
CTX = ssl._create_unverified_context()
results = []


def check(name, ok, info=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (f"  ({info})" if info else ""))


def mail(frm, to, subject, body="Hallo", **headers):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = frm, to, subject
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    m.set_content(body)
    return m


def mx_send(m, env_from, rcpt):
    with smtplib.SMTP("127.0.0.1", 25) as s:
        s.ehlo("sender.example")
        s.starttls(context=CTX)
        s.ehlo("sender.example")
        return s.sendmail(env_from, [rcpt], m.as_bytes())


def imap():
    c = imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=CTX)
    c.login(ACCOUNT, PW)
    return c


def subjects(c, folder="INBOX"):
    c.select(folder)
    _, data = c.search(None, "ALL")
    out = []
    for num in data[0].split():
        _, msg = c.fetch(num, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        out.append(email.message_from_bytes(msg[0][1]).get("Subject", ""))
    return out


def sink_files(after):
    return [p for p in SINK.glob("*.eml") if p.stat().st_mtime >= after]


t0 = time.time()
# 1. inbound to account, extra address, plus address, alias
mx_send(mail("ext@sender.example", ACCOUNT, "E2E direkt"), "ext@sender.example", ACCOUNT)
local, dom = ACCOUNT.split("@")
mx_send(mail("ext@sender.example", f"info@{dom}", "E2E info"), "ext@sender.example", f"info@{dom}")
mx_send(mail("ext@sender.example", f"{local}+news@{dom}", "E2E plus"), "ext@sender.example", f"{local}+news@{dom}")
mx_send(mail("Shop <news@shop.example>", "shop@alias.test", "E2E alias"), "b@shop.example", "shop@alias.test")
time.sleep(4)

# 2. IMAP login with app password, wrong password rejected
try:
    c = imap()
    subs = subjects(c)
    for s in ("E2E direkt", "E2E info", "E2E plus", "E2E alias"):
        check(f"IMAP: '{s}' im Posteingang", s in subs)
    c.select("INBOX")
    _, folders = c.list()
    check("special folders created", all(f.encode() in b"".join(folders) for f in ("Junk", "Sent", "Trash")))
    _, q = c.getquotaroot("INBOX")
    check("quota active", "STORAGE" in str(q), str(q[-1]))
except Exception as e:
    check("IMAP login with app password", False, repr(e))
try:
    imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=CTX).login(ACCOUNT, "falsch-falsch")
    check("wrong password refused", False)
except imaplib.IMAP4.error:
    check("wrong password refused", True)

# 3. spam (GTUBE) rejected at SMTP time
gtube = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"
try:
    mx_send(mail("spam@sender.example", ACCOUNT, "Spam", gtube), "spam@sender.example", ACCOUNT)
    check("GTUBE rejected", False)
except smtplib.SMTPDataError as e:
    check("GTUBE rejected", e.smtp_code == 554, e.smtp_error.decode()[:60])

# 4. spoofed envelope sender of a local address on port 25 -> rejected
try:
    mx_send(mail(ACCOUNT, ACCOUNT, "spoof"), ACCOUNT, ACCOUNT)
    check("spoofed own sender (port 25) rejected", False)
except smtplib.SMTPRecipientsRefused as e:
    check("spoofed own sender (port 25) rejected", True, str(list(e.recipients.values())[0])[:70])
except smtplib.SMTPSenderRefused as e:
    check("spoofed own sender (port 25) rejected", True, str(e.smtp_code))

# 5. submission: send out, DKIM by rspamd, client IP removed
t1 = time.time()
with smtplib.SMTP("127.0.0.1", 587) as s:
    s.starttls(context=CTX)
    s.login(ACCOUNT, PW)
    s.send_message(mail(f"Toddi <{ACCOUNT}>", "friend@outside.example", "E2E raus"))
    try:
        s.send_message(mail("ceo@other.example", "friend@outside.example", "fremder Absender"))
        check("Submission: foreign sender rejected", False)
    except (smtplib.SMTPSenderRefused, smtplib.SMTPRecipientsRefused) as e:
        check("Submission: foreign sender rejected", "553" in str(e) or getattr(e, "smtp_code", 0) == 553)
        s.rset()
    # send-as alias of the same user
    s.send_message(mail("shop@alias.test", "friend@outside.example", "E2E als Alias"))
time.sleep(3)
out = {email.message_from_bytes(p.read_bytes(), policy=default)["Subject"]: p for p in sink_files(t1)}
raw = out.get("E2E raus").read_bytes() if "E2E raus" in out else b""
check("submission delivered", bool(raw))
check("DKIM-signed (rspamd)", b"DKIM-Signature:" in raw and f"d={dom}".encode() in raw)
check("client IP removed (no ESMTPSA Received)", b"ESMTPSA" not in raw)
check("send as alias allowed", "E2E als Alias" in out)

# 6. reply via reverse alias from the account (DKIM verified locally)
fwd = [p for p in SINK.glob("*.eml")]
c = imap()
c.select("INBOX")
_, data = c.search(None, '(SUBJECT "E2E alias")')
_, msg = c.fetch(data[0].split()[-1], "(BODY.PEEK[HEADER.FIELDS (FROM)])")
ra = email.message_from_bytes(msg[0][1], policy=default)["From"].addresses[0].addr_spec
t2 = time.time()
with smtplib.SMTP_SSL("127.0.0.1", 465, context=CTX) as s:
    s.login(ACCOUNT, PW)
    s.send_message(mail(ACCOUNT, ra, "Re: E2E alias", f"Antwort\n\n> geschrieben von {ra}"))
time.sleep(4)
reply = [p for p in sink_files(t2) if b"news@shop.example" in p.read_bytes()[:2000]]
if reply:
    r = email.message_from_bytes(reply[0].read_bytes(), policy=default)
    check("reply via reverse alias", r["From"].addresses[0].addr_spec == "shop@alias.test", str(r["From"]))
    check("reply without account address", ACCOUNT.encode() not in reply[0].read_bytes())
else:
    check("reply via reverse alias", False, f"ra={ra}")

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
