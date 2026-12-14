"""Passkeys / security keys (WebAuthn) for the local web login.

A passkey login replaces password + TOTP. User verification (PIN or
biometrics on the authenticator) is required, so it counts as two factors.
"""

import json
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import webauthn
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .. import localauth as la
from ..config import get_settings
from ..i18n import _
from ..db import get_session
from ..models import User, WebAuthnCredential
from .auth import check_csrf, current_user
from .userauth import client_ip, start_session

router = APIRouter(dependencies=[Depends(check_csrf)])
CHALLENGE_TTL = 300


def rp() -> tuple[str, str]:
    """(rp_id, origin) from ALIASD_BASE_URL - passkeys are bound to that host."""
    u = urlsplit(get_settings().base_url)
    return u.hostname or "localhost", f"{u.scheme}://{u.netloc}"


def _remember(request: Request, key: str, challenge: bytes) -> None:
    request.session[key] = {"c": bytes_to_base64url(challenge), "t": int(time.time())}


def _take(request: Request, key: str) -> bytes:
    data = request.session.pop(key, None)
    if not data or time.time() - data["t"] > CHALLENGE_TTL:
        raise HTTPException(400, _("Anmeldevorgang abgelaufen, bitte neu starten"))
    return base64url_to_bytes(data["c"])


# --- registration (logged in, /me) ------------------------------------------------------

@router.post("/me/passkeys/options")
def register_options(request: Request, user: User = Depends(current_user)):
    rp_id, _origin = rp()
    opts = webauthn.generate_registration_options(
        rp_id=rp_id,
        rp_name="aliasd",
        user_id=f"aliasd-user-{user.id}".encode(),
        user_name=user.email,
        user_display_name=user.name or user.email,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id))
                             for c in user.passkeys],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    _remember(request, "webauthn_reg", opts.challenge)
    return JSONResponse(json.loads(webauthn.options_to_json(opts)))


class RegisterBody(BaseModel):
    name: str
    credential: dict


@router.post("/me/passkeys")
def register(request: Request, body: RegisterBody, user: User = Depends(current_user),
             s: Session = Depends(get_session)):
    rp_id, origin = rp()
    try:
        v = webauthn.verify_registration_response(
            credential=body.credential, expected_challenge=_take(request, "webauthn_reg"),
            expected_rp_id=rp_id, expected_origin=origin, require_user_verification=True,
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, _("Passkey konnte nicht geprüft werden: {error}", error=e))
    s.add(WebAuthnCredential(user=user, credential_id=bytes_to_base64url(v.credential_id),
                             public_key=v.credential_public_key, sign_count=v.sign_count,
                             name=(body.name or "Passkey").strip()[:100]))
    return {"ok": True}


@router.delete("/me/passkeys/{pk_id}", response_class=HTMLResponse)
def delete(pk_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    pk = s.get(WebAuthnCredential, pk_id)
    if pk is None or pk.user_id != user.id:
        raise HTTPException(404)
    s.delete(pk)
    return HTMLResponse("")


# --- login ----------------------------------------------------------------------------------

@router.post("/login/passkey/options")
def login_options(request: Request):
    if get_settings().auth_mode != "local":
        raise HTTPException(404)
    rp_id, _origin = rp()
    opts = webauthn.generate_authentication_options(
        rp_id=rp_id, user_verification=UserVerificationRequirement.REQUIRED,
    )
    _remember(request, "webauthn_auth", opts.challenge)
    return JSONResponse(json.loads(webauthn.options_to_json(opts)))


class LoginBody(BaseModel):
    credential: dict


@router.post("/login/passkey")
def login(request: Request, body: LoginBody, s: Session = Depends(get_session)):
    if get_settings().auth_mode != "local":
        raise HTTPException(404)
    ip = client_ip(request)
    if la.per_ip.blocked(ip):
        raise HTTPException(429, _("Zu viele Fehlversuche. Bitte 15 Minuten warten."))
    challenge = _take(request, "webauthn_auth")
    cred = s.scalar(select(WebAuthnCredential).where(
        WebAuthnCredential.credential_id == str(body.credential.get("id", ""))))
    rp_id, origin = rp()
    try:
        if cred is None:
            raise ValueError(_("unbekannter Passkey"))
        v = webauthn.verify_authentication_response(
            credential=body.credential, expected_challenge=challenge, expected_rp_id=rp_id,
            expected_origin=origin, credential_public_key=cred.public_key,
            credential_current_sign_count=cred.sign_count, require_user_verification=True,
        )
    except Exception as e:
        la.per_ip.fail(ip)
        raise HTTPException(401, _("Passkey-Anmeldung fehlgeschlagen: {error}", error=e))
    cred.sign_count = v.new_sign_count
    cred.last_used_at = datetime.now(timezone.utc)
    start_session(request, cred.user)
    return {"redirect": "/"}
