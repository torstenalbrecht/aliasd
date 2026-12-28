from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

from ..config import get_settings
from ..i18n import LanguageMiddleware, _
from . import accounts, api, clientconfig, passkeys, ui, userauth
from .auth import LoginRequired, SecondFactorRequired, email_from_claims, oauth, setup_oidc


def create_app() -> FastAPI:
    st = get_settings()
    app = FastAPI(title="aliasd", docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
    app.add_middleware(
        SessionMiddleware,
        secret_key=st.secret_key,
        same_site="lax",
        https_only=st.base_url.startswith("https"),
        session_cookie="aliasd_session",
        max_age=st.session_max_age,
    )
    # Bitwarden web vault / extensions call the API cross-origin. Auth is a
    # header (no cookies), so a wildcard origin without credentials is safe.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],  # nosemgrep: wildcard-cors
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Authentication", "X-Api-Key", "Content-Type", "X-Requested-With"],
    )
    setup_oidc()
    # outermost: the language is set before any other middleware or route runs
    app.add_middleware(LanguageMiddleware, default=st.ui_language)

    csp = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
           "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; "
           "frame-ancestors 'none'")
    hsts = st.base_url.startswith("https://")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        h = response.headers
        if not request.url.path.startswith("/api/docs"):  # Swagger UI loads its assets from a CDN
            h.setdefault("Content-Security-Policy", csp)
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "same-origin")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if hsts:
            h.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response

    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")

    @app.exception_handler(LoginRequired)
    async def _login(request: Request, exc: LoginRequired):
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(SecondFactorRequired)
    async def _need_2fa(request: Request, exc: SecondFactorRequired):
        if request.headers.get("HX-Request"):
            return HTMLResponse("", headers={"HX-Redirect": "/me?setup=2fa"})
        return RedirectResponse("/me?setup=2fa", status_code=303)

    if st.auth_mode == "oidc":
        @app.get("/login")
        async def login(request: Request):
            return await oauth.oidc.authorize_redirect(request, f"{st.base_url}/auth/callback")

    @app.get("/auth/callback")
    async def callback(request: Request):
        token = await oauth.oidc.authorize_access_token(request)
        claims = token.get("userinfo") or {}
        email = email_from_claims(claims)
        if not email:
            return HTMLResponse(_("Kein E-Mail-Claim im ID-Token"), status_code=403)
        request.session.update(email=email.lower(), name=claims.get("name"))
        return RedirectResponse("/", status_code=303)

    @app.get("/logout")
    async def logout(request: Request):
        request.session.clear()
        if st.auth_mode == "cloudflare":
            return RedirectResponse("/cdn-cgi/access/logout", status_code=303)
        if st.auth_mode == "local":
            return RedirectResponse("/login", status_code=303)
        return HTMLResponse('Abgemeldet. <a href="/login">Erneut anmelden</a>')

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    app.include_router(clientconfig.router)
    app.include_router(api.router)
    app.include_router(passkeys.router)
    app.include_router(userauth.router)
    app.include_router(accounts.router)
    app.include_router(ui.router)
    return app
