"""Local login (ALIASD_AUTH_MODE=local), own profile and user administration."""

import time

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import localauth as la
from ..config import get_settings
from ..i18n import _
from ..db import get_session
from ..models import User
from ..services import norm
from .auth import admin_user, check_csrf, csrf_token, current_user
from .ui import flash, hx_redirect, page, templates

router = APIRouter(dependencies=[Depends(check_csrf)])


def client_ip(request: Request) -> str:
    return (request.headers.get("cf-connecting-ip")
            or request.headers.get("x-forwarded-for", "").split(",")[0].strip()
            or (request.client.host if request.client else "?"))


def start_session(request: Request, user: User, keep_csrf: bool = False) -> None:
    csrf = request.session.get("csrf") if keep_csrf else None
    request.session.clear()
    request.session.update(uid=user.id, t=int(time.time()), pwv=(user.password_hash or "")[-16:])
    if csrf:
        request.session["csrf"] = csrf
    csrf_token(request)


# --- login / logout ----------------------------------------------------------------------

def login_page(request: Request, error: str | None = None, email: str = "", need_totp: bool = False, status=200):
    return templates.TemplateResponse(
        request, "login.html",
        {"csrf": csrf_token(request), "error": error, "email": email, "need_totp": need_totp,
         "settings": get_settings()},
        status_code=status,
    )


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    if get_settings().auth_mode != "local":
        return RedirectResponse("/", status_code=303)
    return login_page(request)


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    totp: str = Form(""),
    s: Session = Depends(get_session),
):
    if get_settings().auth_mode != "local":
        raise HTTPException(404)
    email = norm(email)
    ip = client_ip(request)
    if la.per_ip.blocked(ip) or la.per_account.blocked(email):
        return login_page(request, _("Zu viele Fehlversuche. Bitte 15 Minuten warten."), email, status=429)

    user = s.scalar(select(User).where(User.email == email))
    ok = la.verify_password(password, user.password_hash if user else None)
    if not ok:
        la.per_ip.fail(ip)
        la.per_account.fail(email)
        return login_page(request, _("E-Mail oder Passwort falsch."), email, status=401)

    if user.passkeys and not user.totp_secret:
        # a passkey is the second factor here; password alone must not bypass it
        return login_page(request, _("Für dieses Konto ist ein Passkey eingerichtet. Bitte „Mit Passkey anmelden“."),
                          email, status=401)

    if user.totp_secret:
        if not totp:
            return login_page(request, None, email, need_totp=True)
        step = la.verify_totp(user.totp_secret, totp, user.totp_last)
        if step is None:
            la.per_ip.fail(ip)
            la.per_account.fail(email)
            return login_page(request, _("Code aus der Authenticator-App ist falsch."), email, need_totp=True, status=401)
        user.totp_last = step

    la.per_account.reset(email)
    start_session(request, user)
    return RedirectResponse("/", status_code=303)


# --- own profile -----------------------------------------------------------------------------

@router.get("/me", response_class=HTMLResponse)
def me_page(request: Request, setup: str = "", user: User = Depends(current_user)):
    return page(request, "me.html", user, local=get_settings().auth_mode == "local",
                need_2fa=setup == "2fa" and not user.totp_secret and not user.passkeys)


@router.post("/me/password")
def me_password(
    request: Request,
    current: str = Form(...),
    new: str = Form(...),
    repeat: str = Form(...),
    user: User = Depends(current_user),
):
    if not la.verify_password(current, user.password_hash):
        return flash(_("Aktuelles Passwort ist falsch"))
    if new != repeat:
        return flash(_("Die neuen Passwörter stimmen nicht überein"))
    if problem := la.password_problem(new):
        return flash(problem)
    user.password_hash = la.hash_password(new)
    start_session(request, user, keep_csrf=True)  # other sessions end: their hash version is stale
    return flash(_("Passwort geändert. Andere Sitzungen sind abgemeldet."), "ok")


@router.post("/me/totp/start", response_class=HTMLResponse)
def totp_start(request: Request, user: User = Depends(current_user)):
    secret = la.new_totp_secret()
    request.session["totp_pending"] = secret
    uri = la.totp_uri(secret, user.email)
    return page(request, "_totp_setup.html", user, secret=secret, qr=la.qr_svg(uri))


@router.post("/me/totp/confirm")
def totp_confirm(request: Request, code: str = Form(...), user: User = Depends(current_user)):
    secret = request.session.get("totp_pending")
    if not secret:
        return flash(_("Einrichtung abgelaufen, bitte neu starten"))
    step = la.verify_totp(secret, code, None)
    if step is None:
        return flash(_("Code passt nicht. Uhrzeit des Handys prüfen und erneut versuchen."))
    user.totp_secret, user.totp_last = secret, step
    request.session.pop("totp_pending", None)
    return hx_redirect("/me")


@router.post("/me/totp/disable")
def totp_disable(password: str = Form(...), user: User = Depends(current_user)):
    if not la.verify_password(password, user.password_hash):
        return flash(_("Passwort ist falsch"))
    user.totp_secret = user.totp_last = None
    return hx_redirect("/me")


# --- user administration (admin) ---------------------------------------------------------------

@router.get("/users", response_class=HTMLResponse)
def users_page(request: Request, user: User = Depends(admin_user), s: Session = Depends(get_session)):
    users = s.scalars(select(User).order_by(User.email)).all()
    return page(request, "users.html", user, users=users, local=get_settings().auth_mode == "local")


@router.post("/users", response_class=HTMLResponse)
def users_create(
    request: Request,
    email: str = Form(...),
    name: str = Form(""),
    is_admin: bool = Form(False),
    user: User = Depends(admin_user),
    s: Session = Depends(get_session),
):
    email = norm(email)
    if "@" not in email:
        return flash(_("Ungültige Adresse"))
    if s.scalar(select(User).where(User.email == email)):
        return flash(_("Benutzer existiert bereits"))
    pw = la.random_password()
    s.add(User(email=email, name=name or None, is_admin=is_admin, password_hash=la.hash_password(pw)))
    s.flush()
    return users_page_with(request, user, s, _("{email} angelegt. Startpasswort (wird nur jetzt angezeigt):", email=email), pw)


def users_page_with(request, user, s, msg, pw):
    users = s.scalars(select(User).order_by(User.email)).all()
    return page(request, "users.html", user, users=users, local=get_settings().auth_mode == "local",
                notice=msg, secret_value=pw)


@router.post("/users/{uid}/reset", response_class=HTMLResponse)
def users_reset(request: Request, uid: int, user: User = Depends(admin_user), s: Session = Depends(get_session)):
    u = s.get(User, uid)
    if u is None:
        raise HTTPException(404)
    pw = la.random_password()
    u.password_hash = la.hash_password(pw)  # also ends that user's sessions
    u.totp_secret = u.totp_last = None
    u.passkeys.clear()
    return users_page_with(request, user, s, _("Neues Passwort für {email} (2FA und Passkeys zurückgesetzt):", email=u.email), pw)


@router.post("/users/{uid}/admin")
def users_toggle_admin(uid: int, user: User = Depends(admin_user), s: Session = Depends(get_session)):
    u = s.get(User, uid)
    if u is None:
        raise HTTPException(404)
    if u.id == user.id:
        return flash(_("Du kannst dir die Admin-Rechte nicht selbst entziehen"))
    u.is_admin = not u.is_admin
    return hx_redirect("/users")


@router.delete("/users/{uid}")
def users_delete(uid: int, user: User = Depends(admin_user), s: Session = Depends(get_session)):
    u = s.get(User, uid)
    if u is None:
        raise HTTPException(404)
    if u.id == user.id:
        return flash(_("Du kannst dich nicht selbst löschen"))
    if u.aliases or u.accounts:
        return flash(_("{email} hat noch {aliases} Aliase und {accounts} Konten", email=u.email, aliases=len(u.aliases), accounts=len(u.accounts)))
    s.delete(u)
    return hx_redirect("/users")
