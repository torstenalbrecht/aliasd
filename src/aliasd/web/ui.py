"""HTMX web UI."""

import html
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import i18n
from ..config import get_settings
from ..i18n import _
from ..db import get_session
from ..mail import dkim_util, pgp
from ..mail.sender import send_mail
from ..models import Alias, ApiKey, Contact, Domain, EmailLog, Mailbox, User
from ..services import (
    AliasError,
    create_alias,
    create_api_key,
    delete_alias,
    domain_of,
    get_or_create_contact,
    is_local_account,
    is_our_domain,
    norm,
    usable_domains,
)
from .auth import admin_user, check_csrf, csrf_token, current_user

def _i18n_context(request: Request) -> dict:
    return {"lang": i18n.current(), "languages": i18n.LANGUAGES}


templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"), context_processors=[_i18n_context])
templates.env.filters["fromjson"] = lambda v: __import__("json").loads(v) if v else None
templates.env.filters["d"] = lambda v: i18n.fmt_date(v)
templates.env.filters["dt"] = lambda v, short=False: i18n.fmt_date(v, with_time=True, short=short)
templates.env.globals["_"] = i18n.gettext
router = APIRouter(dependencies=[Depends(check_csrf)])


def page(request: Request, name: str, user: User, **ctx):
    from datetime import datetime, timezone

    from ..services import SCOPE_PRESETS

    return templates.TemplateResponse(
        request, name, {"user": user, "csrf": csrf_token(request), "settings": get_settings(),
                        "now": datetime.now(timezone.utc), "scope_presets": SCOPE_PRESETS, **ctx}
    )


def flash(msg: str, kind: str = "error") -> HTMLResponse:
    """Render an error/info message into #flash without swapping the target.
    `msg` is plain text (already translated) and gets escaped."""
    return HTMLResponse(
        f'<p class="flash {kind}">{html.escape(msg)}</p>',
        headers={"HX-Retarget": "#flash", "HX-Reswap": "innerHTML"},
    )


def hx_redirect(url: str) -> HTMLResponse:
    return HTMLResponse("", headers={"HX-Redirect": url})


def own(s: Session, model, obj_id: int, user: User):
    obj = s.get(model, obj_id)
    if obj is None:
        raise HTTPException(404)
    owner = obj.alias.user_id if isinstance(obj, Contact) else getattr(obj, "user_id", None)
    if owner != user.id:
        raise HTTPException(404)
    return obj


# --- aliases ------------------------------------------------------------------------

@router.get("/", response_class=HTMLResponse)
def aliases_page(request: Request, q: str = "", user: User = Depends(current_user), s: Session = Depends(get_session)):
    stmt = select(Alias).where(Alias.user_id == user.id).order_by(Alias.created_at.desc())
    if q:
        stmt = stmt.where(Alias.email.ilike(f"%{q}%") | Alias.note.ilike(f"%{q}%"))
    return page(request, "aliases.html", user, aliases=s.scalars(stmt).all(),
                domains=usable_domains(s, user), q=q)


@router.post("/aliases", response_class=HTMLResponse)
def aliases_create(
    request: Request,
    domain: str = Form(...),
    local_part: str = Form(""),
    note: str = Form(""),
    site: str = Form(""),
    user: User = Depends(current_user),
    s: Session = Depends(get_session),
):
    try:
        a = create_alias(s, user, domain=domain, local_part=local_part or None, note=note or None,
                         site=site or None)
    except AliasError as e:
        return flash(e.translated())
    return page(request, "_alias_row.html", user, a=a, new=True)


@router.post("/aliases/{alias_id}/toggle", response_class=HTMLResponse)
def alias_toggle(request: Request, alias_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    a = own(s, Alias, alias_id, user)
    a.enabled = not a.enabled
    return page(request, "_alias_row.html", user, a=a)


@router.delete("/aliases/{alias_id}", response_class=HTMLResponse)
def alias_delete(alias_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    delete_alias(s, own(s, Alias, alias_id, user))
    return HTMLResponse("")


@router.get("/aliases/{alias_id}", response_class=HTMLResponse)
def alias_detail(request: Request, alias_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    a = own(s, Alias, alias_id, user)
    contacts = sorted(a.contacts, key=lambda c: c.created_at, reverse=True)
    return page(request, "alias_detail.html", user, a=a, contacts=contacts,
                mailboxes=[m for m in user.mailboxes if m.verified])


@router.post("/aliases/{alias_id}")
async def alias_update(request: Request, alias_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    a = own(s, Alias, alias_id, user)
    form = await request.form()
    ids = {int(x) for x in form.getlist("mailbox")}
    chosen = [m for m in user.mailboxes if m.id in ids and m.verified]
    if not chosen:
        return flash(_("Mindestens ein Postfach auswählen"))
    a.name = (form.get("name") or "").strip() or None
    a.note = (form.get("note") or "").strip() or None
    a.mailboxes = chosen
    return flash(_("Gespeichert"), "ok")


@router.post("/aliases/{alias_id}/contacts", response_class=HTMLResponse)
def contact_create(request: Request, alias_id: int, email: str = Form(...), user: User = Depends(current_user),
                   s: Session = Depends(get_session)):
    a = own(s, Alias, alias_id, user)
    if "@" not in norm(email):
        return flash(_("Ungültige Adresse"))
    c = get_or_create_contact(s, a, email)
    return page(request, "_contact_row.html", user, c=c, new=True)


@router.post("/contacts/{contact_id}/toggle", response_class=HTMLResponse)
def contact_toggle(request: Request, contact_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    c = own(s, Contact, contact_id, user)
    c.blocked = not c.blocked
    return page(request, "_contact_row.html", user, c=c)


# --- mailboxes ----------------------------------------------------------------------

def _serializer():
    return URLSafeTimedSerializer(get_settings().secret_key, salt="mailbox-verify")


def send_verification(mb: Mailbox) -> None:
    st = get_settings()
    link = f"{st.base_url}/mailboxes/verify?token={_serializer().dumps(mb.id)}"
    m = EmailMessage()
    m["From"] = f"aliasd <noreply@{st.reply_domain}>"
    m["To"] = mb.email
    m["Subject"] = _("Postfach für aliasd bestätigen")
    m.set_content(_("Bitte bestätige dieses Postfach für deine Aliase:\n\n{link}\n\nDer Link ist 24 Stunden gültig.",
                    link=link))
    send_mail(f"noreply@{st.reply_domain}", mb.email, dkim_util.sign(m.as_bytes(policy=SMTP), st.reply_domain))


@router.get("/mailboxes", response_class=HTMLResponse)
def mailboxes_page(request: Request, user: User = Depends(current_user)):
    return page(request, "mailboxes.html", user, mailboxes=user.mailboxes)


@router.post("/mailboxes")
def mailbox_add(email: str = Form(...), user: User = Depends(current_user), s: Session = Depends(get_session)):
    email = norm(email)
    if "@" not in email:
        return flash(_("Ungültige Adresse"))
    if is_our_domain(s, domain_of(email)) and not is_local_account(s, email):
        return flash(_("Auf eigenen Domains sind nur hier gehostete Konten als Postfach erlaubt (sonst Mail-Schleife)"))
    if any(m.email == email for m in user.mailboxes):
        return flash(_("Postfach existiert bereits"))
    mb = Mailbox(user=user, email=email)
    s.add(mb)
    s.flush()
    try:
        send_verification(mb)
    except Exception as e:
        return flash(_("Postfach angelegt, Bestätigungsmail fehlgeschlagen: {error}", error=e))
    return HTMLResponse("", headers={"HX-Refresh": "true"})


@router.post("/mailboxes/{mailbox_id}/resend")
def mailbox_resend(mailbox_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    mb = own(s, Mailbox, mailbox_id, user)
    try:
        send_verification(mb)
    except Exception as e:
        return flash(_("Versand fehlgeschlagen: {error}", error=e))
    return flash(_("Bestätigungsmail erneut gesendet"), "ok")


@router.get("/mailboxes/verify")
def mailbox_verify(token: str, s: Session = Depends(get_session)):
    try:
        mb_id = _serializer().loads(token, max_age=86400)
    except BadSignature:
        raise HTTPException(400, _("Link ungültig oder abgelaufen"))
    mb = s.get(Mailbox, mb_id)
    if mb:
        mb.verified = True
    return RedirectResponse("/mailboxes", status_code=303)


@router.post("/mailboxes/{mailbox_id}/pgp")
async def mailbox_pgp(request: Request, mailbox_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    mb = own(s, Mailbox, mailbox_id, user)
    form = await request.form()
    key = (form.get("pgp_public_key") or "").strip()
    if key:
        try:
            mb.pgp_fingerprint = pgp.import_key(key)
        except pgp.PGPError as e:
            return flash(_(str(e)))
        mb.pgp_public_key = key
    mb.pgp_enabled = bool(form.get("pgp_enabled")) and bool(mb.pgp_public_key)
    if mb.pgp_enabled:
        return flash(_("PGP für {email}: aktiv ({fingerprint})", email=mb.email, fingerprint=mb.pgp_fingerprint), "ok")
    return flash(_("PGP für {email}: aus", email=mb.email), "ok")


@router.delete("/mailboxes/{mailbox_id}", response_class=HTMLResponse)
def mailbox_delete(mailbox_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    mb = own(s, Mailbox, mailbox_id, user)
    orphaned = [a.email for a in user.aliases if a.mailboxes == [mb]]
    if orphaned:
        return flash(_("Noch {n} Aliase hängen nur an diesem Postfach (z. B. {example})", n=len(orphaned), example=orphaned[0]))
    s.delete(mb)
    return HTMLResponse("")


# --- API keys -----------------------------------------------------------------------

@router.get("/api-keys", response_class=HTMLResponse)
def api_keys_page(request: Request, user: User = Depends(current_user)):
    return page(request, "api_keys.html", user, keys=user.api_keys)


def _scope_label(scopes: str) -> str:
    from ..services import SCOPE_PRESETS

    for label, value in SCOPE_PRESETS.values():
        if value == scopes:
            return _(label)
    return scopes


templates.env.filters["scope_label"] = _scope_label


@router.post("/api-keys", response_class=HTMLResponse)
def api_key_create(request: Request, name: str = Form(...), preset: str = Form("bitwarden"),
                   expires_days: int = Form(0), user: User = Depends(current_user), s: Session = Depends(get_session)):
    from ..services import SCOPE_PRESETS

    scopes = SCOPE_PRESETS.get(preset, SCOPE_PRESETS["bitwarden"])[1]
    k, raw = create_api_key(s, user, name.strip() or "API-Key", scopes=scopes,
                            expires_days=expires_days if expires_days > 0 else None)
    return page(request, "api_keys.html", user, keys=user.api_keys, new_key=raw)


@router.delete("/api-keys/{key_id}", response_class=HTMLResponse)
def api_key_delete(key_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    s.delete(own(s, ApiKey, key_id, user))
    return HTMLResponse("")


# --- logs ------------------------------------------------------------------------------

@router.get("/logs", response_class=HTMLResponse)
def logs_page(request: Request, user: User = Depends(current_user), s: Session = Depends(get_session)):
    rows = s.execute(
        select(EmailLog, Alias.email)
        .join(Alias, EmailLog.alias_id == Alias.id)
        .where(Alias.user_id == user.id)
        .order_by(EmailLog.created_at.desc())
        .limit(200)
    ).all()
    return page(request, "logs.html", user, rows=rows)


# --- domains (admin) ------------------------------------------------------------------

@router.get("/domains", response_class=HTMLResponse)
def domains_page(request: Request, user: User = Depends(admin_user), s: Session = Depends(get_session)):
    return page(request, "domains.html", user, domains=s.scalars(select(Domain).order_by(Domain.domain)).all())


@router.post("/domains")
def domain_add(
    domain: str = Form(...),
    kind: str = Form("alias"),
    user: User = Depends(admin_user),
    s: Session = Depends(get_session),
):
    domain = domain.strip().lower()
    if not domain or is_our_domain(s, domain):
        return flash(_("Domain leer oder schon vorhanden"))
    s.add(Domain(domain=domain, is_alias_domain=kind in ("alias", "mail+alias"),
                 is_mail_domain=kind in ("mail", "mail+alias")))
    return hx_redirect("/domains")


@router.post("/domains/{domain_id}/toggle")
def domain_toggle(domain_id: int, user: User = Depends(admin_user), s: Session = Depends(get_session)):
    d = s.get(Domain, domain_id)
    if d is None:
        raise HTTPException(404)
    d.active = not d.active
    return hx_redirect("/domains")


@router.post("/domains/{domain_id}/delete")
def domain_delete(domain_id: int, with_aliases: bool = Form(False), user: User = Depends(admin_user),
                  s: Session = Depends(get_session)):
    from ..services import USAGE_LABELS, delete_domain

    d = s.get(Domain, domain_id)
    if d is None:
        raise HTTPException(404)
    name = d.domain
    blocking = delete_domain(s, d, with_aliases=with_aliases)
    if blocking:
        parts = ", ".join(f"{n} {_(USAGE_LABELS[k])}" for k, n in blocking.items())
        return flash(_("{domain} wird noch benutzt: {parts}. Erst entfernen oder die Domain nur deaktivieren.",
                       domain=name, parts=parts))
    return hx_redirect("/domains")


@router.get("/lang/{code}")
def set_language(code: str, next: str = "/"):
    """Language switcher: remembered in a cookie for a year (no login needed)."""
    if not next.startswith("/") or next.startswith("//") or "\\" in next:
        next = "/"
    r = RedirectResponse(next, status_code=303)
    if code in i18n.LANGUAGES:
        r.set_cookie(i18n.COOKIE, code, max_age=365 * 86400, samesite="lax",
                     secure=get_settings().base_url.startswith("https"))
    return r
