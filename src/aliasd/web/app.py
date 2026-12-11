from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

from ..config import get_settings
from . import accounts, api, clientconfig, ui, userauth
from .auth import LoginRequired, email_from_claims, oauth, setup_oidc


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
        allow_origins=["*"],
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Authentication", "X-Api-Key", "Content-Type", "X-Requested-With"],
    )
    setup_oidc()

    @app.exception_handler(LoginRequired)
    async def _login(request: Request, exc: LoginRequired):
        return RedirectResponse("/login", status_code=303)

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
            return HTMLResponse("Kein E-Mail-Claim im ID-Token", status_code=403)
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
    app.include_router(userauth.router)
    app.include_router(accounts.router)
    app.include_router(ui.router)
    return app
