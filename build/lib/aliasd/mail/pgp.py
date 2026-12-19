"""PGP/MIME (RFC 3156) encryption of forwarded mail."""

import copy
import tempfile
from email.encoders import encode_7or8bit
from email.message import Message
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.policy import SMTP

import gnupg


class PGPError(RuntimeError):
    pass


def import_key(public_key: str) -> str:
    """Validate a public key and return its fingerprint."""
    with tempfile.TemporaryDirectory() as home:
        gpg = gnupg.GPG(gnupghome=home)
        res = gpg.import_keys(public_key)
        if not res.fingerprints:
            raise PGPError("Kein gültiger öffentlicher PGP-Schlüssel")
        return res.fingerprints[0]


def is_encrypted(msg: Message) -> bool:
    if msg.get_content_type() == "multipart/encrypted":
        return True
    if not msg.is_multipart():
        payload = msg.get_payload(decode=True) or b""
        return b"-----BEGIN PGP MESSAGE-----" in payload
    return False


def encrypt(msg: Message, public_key: str) -> Message:
    """Return a new multipart/encrypted message.

    Routing headers (From, To, Subject, ...) stay visible; the original
    MIME body including all attachments becomes the encrypted payload.
    """
    if is_encrypted(msg):
        return msg

    inner = copy.deepcopy(msg)
    for name in set(inner.keys()):
        if not name.lower().startswith("content-"):
            del inner[name]
    plaintext = inner.as_bytes(policy=SMTP)

    with tempfile.TemporaryDirectory() as home:
        gpg = gnupg.GPG(gnupghome=home)
        fps = gpg.import_keys(public_key).fingerprints
        if not fps:
            raise PGPError("PGP key import failed")
        res = gpg.encrypt(plaintext, fps[0], always_trust=True, armor=True)
        if not res.ok:
            raise PGPError(f"PGP encryption failed: {res.status}")
        armored = str(res)

    outer = MIMEMultipart("encrypted", protocol="application/pgp-encrypted")
    ver = MIMEApplication("Version: 1\n", "pgp-encrypted", _encoder=encode_7or8bit)
    ver["Content-Description"] = "PGP/MIME version identification"
    body = MIMEApplication(armored, "octet-stream", _encoder=encode_7or8bit, name="encrypted.asc")
    body["Content-Description"] = "OpenPGP encrypted message"
    body["Content-Disposition"] = 'inline; filename="encrypted.asc"'
    outer.attach(ver)
    outer.attach(body)

    for name, value in msg.items():
        low = name.lower()
        if not low.startswith("content-") and low != "mime-version":
            outer[name] = str(value)
    return outer
