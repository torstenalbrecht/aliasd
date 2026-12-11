"""Authentication.

UI login, selected by ALIASD_AUTH_MODE:
  local       users and passwords in aliasd (optional TOTP), see web/userauth.py
  cloudflare  Cloudflare Access sits in front (via Tunnel). We verify the
              Cf-Access-Jwt-Assertion JWT against the team's JWKS + AUD.
              Entra ID can be the IdP inside Cloudflare Access.
  oidc        Direct OIDC login, e.g. Microsoft Entra ID (Azure AD).
  dev         Fixed user, local development only.

API: API key in `Authorization: Bearer <key>` (addy.io style),
`Authentication: <key>` (SimpleLogin style) or `X-Api-Key`.
"""

import secrets
from functools import lru_cache

import jwt
from authlib.integrations.starlette_client import OAuth
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_session
from ..models import User
from ..services import get_or_provision_user, user_for_api_key


class LoginRequired(Exception):
    pass


# --- Cloudflare Access ----------------------------------------------------------

@lru_cache
def _cf_jwks() -> jwt.PyJWKClient:
    return jwt.PyJWKClient(f"https://{get_settings().cf_team_domain}/cdn-cgi/access/certs", cache_keys=True)


def verify_cf_token(token: str) -> dict:
    st = get_settings()
    key = _cf_jwks().get_signing_key_from_jwt(token).key
    return jwt.decode(
        token, key, algorithms=["RS256"], audience=st.cf_access_aud, issuer=f"https://{st.cf_team_domain}"
    )


# --- OIDC -----------------------------------------------------------------------

oauth = OAuth()


def setup_oidc() -> None:
    st = get_settings()
    if st.auth_mode == "oidc":
        oauth.register(
            "oidc",
            server_metadata_url=st.oidc_metadata_url,
            client_id=st.oidc_client_id,
            client_secret=st.oidc_client_secret,
            client_kwargs={"scope": st.oidc_scopes},
        )


def email_from_claims(claims: dict) -> str | None:
    # Entra ID: `email` only if configured as optional claim; UPN otherwise.
    return claims.get("email") or claims.get("preferred_username") or claims.get("upn")


# --- dependencies ---------------------------------------------------------------

def current_user(request: Request, s: Session = Depends(get_session)) -> User:
    st = get_settings()
    email = name = None

    if st.auth_mode == "local":
        import time

        uid = request.session.get("uid")
        user = s.get(User, uid) if uid else None
        fresh = time.time() - request.session.get("t", 0) < st.session_max_age
        if user is None or not fresh or request.session.get("pwv") != (user.password_hash or "")[-16:]:
            request.session.pop("uid", None)
            raise LoginRequired()
        return user

    if st.auth_mode == "dev":
        email = st.dev_user_email
    elif st.auth_mode == "cloudflare":
        token = request.headers.get("Cf-Access-Jwt-Assertion") or request.cookies.get("CF_Authorization")
        if not token:
            raise HTTPException(401, "Cloudflare Access token missing")
        try:
            claims = verify_cf_token(token)
        except jwt.PyJWTError as e:
            raise HTTPException(401, f"Invalid Cloudflare Access token: {e}")
        email = claims.get("email")
    else:  # oidc
        email = request.session.get("email")
        name = request.session.get("name")
        if not email:
            raise LoginRequired()

    user = get_or_provision_user(s, email, name) if email else None
    if user is None:
        raise HTTPException(403, f"{email} hat keinen Zugang")
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(403, "Nur für Admins")
    return user


def api_user(request: Request, s: Session = Depends(get_session)) -> User:
    h = request.headers
    raw = h.get("Authentication") or h.get("X-Api-Key") or ""
    auth = h.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        raw = auth[7:]
    user = user_for_api_key(s, raw)
    if user is None:
        raise HTTPException(401, "Invalid API key")
    return user


# --- CSRF for the HTMX UI --------------------------------------------------------

def csrf_token(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = request.session["csrf"] = secrets.token_urlsafe(24)
    return tok


async def check_csrf(request: Request) -> None:
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    sent = request.headers.get("X-CSRF-Token")
    if not sent:
        form = await request.form()
        sent = form.get("csrf")
    if not sent or sent != request.session.get("csrf"):
        raise HTTPException(403, "CSRF check failed")
