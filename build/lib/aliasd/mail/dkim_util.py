"""DKIM signing (outgoing) and verification (anti-spoofing for replies)."""

import email
import logging
from functools import lru_cache
from pathlib import Path

import dkim
import dkim.dnsplug
from dkim.util import parse_tag_value

from ..config import get_settings

log = logging.getLogger(__name__)

SIGN_HEADERS = [
    b"From", b"To", b"Cc", b"Subject", b"Date", b"Message-ID", b"Reply-To",
    b"In-Reply-To", b"References", b"MIME-Version", b"Content-Type",
    b"Content-Transfer-Encoding", b"List-Unsubscribe",
]


@lru_cache
def _private_key() -> bytes | None:
    path = get_settings().dkim_private_key_path
    return Path(path).read_bytes() if path else None


def sign(data: bytes, domain: str) -> bytes:
    """Prepend a DKIM-Signature for `domain`. No-op if no key is configured."""
    key = _private_key()
    if not key:
        return data
    present = {k.lower().encode() for k in email.message_from_bytes(data).keys()}
    headers = [h for h in SIGN_HEADERS if h.lower() in present]
    sig = dkim.sign(
        data,
        selector=get_settings().dkim_selector.encode(),
        domain=domain.encode(),
        privkey=key,
        include_headers=headers,
        canonicalize=(b"relaxed", b"relaxed"),
    )
    return sig + data


def verified_domains(raw: bytes, dnsfunc=None) -> set[str]:
    """Return the d= domains of all DKIM signatures that verify."""
    msg = email.message_from_bytes(raw)
    sigs = msg.get_all("DKIM-Signature") or []
    checker = dkim.DKIM(raw)
    out = set()
    for idx, sig in enumerate(sigs):
        try:
            tags = parse_tag_value(" ".join(str(sig).split()).encode())
            kwargs = {"idx": idx}
            if dnsfunc is not None:
                kwargs["dnsfunc"] = dnsfunc
            if checker.verify(**kwargs):
                out.add(tags[b"d"].decode().lower())
        except Exception as e:  # malformed signature, DNS error, ...
            log.info("DKIM signature %d failed: %s", idx, e)
    return out


def aligned(dkim_domain: str, from_domain: str) -> bool:
    """Relaxed alignment approximation (shared parent at a dot boundary)."""
    a, b = dkim_domain.lower(), from_domain.lower()
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def public_key_txt() -> bytes | None:
    """Our DKIM TXT record value, derived from the private key."""
    key = _private_key()
    if not key:
        return None
    import base64

    from cryptography.hazmat.primitives import serialization

    priv = serialization.load_pem_private_key(key, password=None)
    der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return b"v=DKIM1; k=rsa; p=" + base64.b64encode(der)


def local_first_dnsfunc(is_ours, fallback=None):
    """DKIM key lookup that answers for our own domains without DNS.

    Mail from hosted accounts is signed by rspamd with our key; verifying it
    locally works before DNS has propagated and cannot be spoofed (the
    signature still has to verify against our key).
    """
    selector = get_settings().dkim_selector

    def lookup(name, timeout=5):
        n = name.decode() if isinstance(name, bytes) else name
        n = n.rstrip(".").lower()
        prefix = f"{selector}._domainkey."
        if n.startswith(prefix) and is_ours(n[len(prefix):]):
            return public_key_txt()
        if fallback is not None:
            return fallback(name, timeout=timeout)
        return dkim.dnsplug.get_txt(name, timeout=timeout)

    return lookup
