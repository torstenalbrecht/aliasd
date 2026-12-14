"""Local login: password hashing (scrypt), TOTP (RFC 6238) and login throttling.

Only the standard library is used for the crypto parts.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from urllib.parse import quote

from .config import get_settings

# --- passwords -------------------------------------------------------------------------

_N, _R, _P = 2**15, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=64 * 1024 * 1024)
    b = base64.b64encode
    return f"scrypt${_N}${_R}${_P}${b(salt).decode()}${b(dk).decode()}"


def verify_password(password: str, stored: str | None) -> bool:
    if not stored:
        # same work as a real check, so unknown users are not faster to reject
        hash_password(password)
        return False
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


def password_problem(password: str) -> str | None:
    n = get_settings().password_min_length
    if len(password) < n:
        from .i18n import gettext

        return gettext("Das Passwort muss mindestens {n} Zeichen lang sein.", n=n)
    return None


def random_password() -> str:
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(4))


# --- TOTP --------------------------------------------------------------------------------

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def totp_now(secret: str, at: float | None = None) -> str:
    return _hotp(secret, int((at or time.time()) // 30))


def verify_totp(secret: str, code: str, last_step: int | None, at: float | None = None) -> int | None:
    """Return the accepted time step, or None. Allows ±1 step, rejects reuse."""
    code = "".join(c for c in (code or "") if c.isdigit())
    if len(code) != 6:
        return None
    now = int((at or time.time()) // 30)
    for step in (now - 1, now, now + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(_hotp(secret, step), code):
            return step
    return None


def totp_uri(secret: str, email: str) -> str:
    issuer = quote(f"aliasd {get_settings().hostname}")
    return f"otpauth://totp/{issuer}:{quote(email)}?secret={secret}&issuer={issuer}&digits=6&period=30"


def qr_svg(data: str) -> str:
    import qrcode
    import qrcode.image.svg

    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    svg = img.to_string(encoding="unicode")
    return svg[svg.index("<svg"):]


# --- throttling --------------------------------------------------------------------------

class Throttle:
    """Max `limit` failures per key within `window` seconds (in memory, per process)."""

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        return [t for t in self._fails.get(key, []) if now - t < self.window]

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key, time.monotonic())) >= self.limit

    def fail(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._fails[key] = self._recent(key, now) + [now]

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


per_account = Throttle(limit=5, window=15 * 60)
per_ip = Throttle(limit=20, window=15 * 60)
