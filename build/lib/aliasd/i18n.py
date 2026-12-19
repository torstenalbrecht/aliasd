"""Web UI languages: German (source strings) and English.

Messages are written in German in the code and templates and wrapped in
`_()`; `catalog_en.py` maps them to English. Placeholders use str.format:
`_("{email} angelegt", email=e)`. A missing translation falls back to German,
`tests/test_i18n.py` makes sure that does not happen.

The language of a request: cookie `aliasd_lang` (set by the switcher) →
browser `Accept-Language` → ALIASD_UI_LANGUAGE.
"""

from contextvars import ContextVar
from datetime import datetime

from .catalog_en import EN

LANGUAGES = {"de": "Deutsch", "en": "English"}
COOKIE = "aliasd_lang"
_current: ContextVar[str] = ContextVar("aliasd_lang", default="de")


def current() -> str:
    return _current.get()


def set_current(lang: str):
    return _current.set(lang if lang in LANGUAGES else "de")


def reset(token) -> None:
    _current.reset(token)


def gettext(msg: str, /, **params) -> str:
    text = EN.get(msg, msg) if _current.get() == "en" else msg
    return text.format(**params) if params else text


_ = gettext


def negotiate(cookie: str | None, accept_language: str | None, default: str) -> str:
    if cookie in LANGUAGES:
        return cookie
    if default in LANGUAGES:
        return default
    prefs = []
    for i, part in enumerate((accept_language or "").split(",")):
        tag, _sep, params = part.strip().partition(";")
        q = 1.0
        if params.strip().startswith("q="):
            try:
                q = float(params.strip()[2:])
            except ValueError:
                q = 0.0
        prefs.append((-q, i, tag.strip().lower()[:2]))
    for _q, _i, tag in sorted(prefs):
        if tag in LANGUAGES:
            return tag
    return "en" if accept_language else "de"


def fmt_date(value: datetime | None, with_time: bool = False, short: bool = False) -> str:
    if not value:
        return ""
    if _current.get() == "en":
        f = "%b %d" if short else "%b %d, %Y"
        return value.strftime(f + (" %H:%M" if with_time else ""))
    f = "%d.%m." if short else "%d.%m.%Y"
    return value.strftime(f + (" %H:%M" if with_time else ""))


class LanguageMiddleware:
    """Pure ASGI, so the language is visible in sync endpoints (thread pool) too."""

    def __init__(self, app, default: str = "auto"):
        self.app = app
        self.default = default

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        cookie = None
        for part in headers.get("cookie", "").split(";"):
            name, _sep, value = part.strip().partition("=")
            if name == COOKIE:
                cookie = value
        token = set_current(negotiate(cookie, headers.get("accept-language"), self.default))
        try:
            await self.app(scope, receive, send)
        finally:
            reset(token)
