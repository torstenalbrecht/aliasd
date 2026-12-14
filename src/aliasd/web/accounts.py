"""UI for hosted accounts (IMAP mailboxes), app passwords and DNS status."""

import json

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..i18n import _
from ..db import get_session
from ..models import Account, AccountAddress, AppPassword, Domain, User
from ..services import AliasError, add_account_address, create_account, create_app_password, norm
from .auth import admin_user, check_csrf, current_user
from .ui import flash, hx_redirect, page

router = APIRouter(dependencies=[Depends(check_csrf)])


def own_account(s: Session, acc_id: int, user: User) -> Account:
    acc = s.get(Account, acc_id)
    if acc is None or (acc.user_id != user.id and not user.is_admin):
        raise HTTPException(404)
    return acc


@router.get("/accounts", response_class=HTMLResponse)
def accounts_page(request: Request, user: User = Depends(current_user), s: Session = Depends(get_session)):
    stmt = select(Account).order_by(Account.email)
    if not user.is_admin:
        stmt = stmt.where(Account.user_id == user.id)
    domains = s.scalars(select(Domain).where(Domain.is_mail_domain, Domain.active).order_by(Domain.domain)).all()
    return page(request, "accounts.html", user, accounts=s.scalars(stmt).all(), domains=domains)


@router.post("/accounts")
def account_create(
    local: str = Form(...),
    domain: str = Form(...),
    owner: str = Form(""),
    name: str = Form(""),
    quota_mb: int = Form(10240),
    user: User = Depends(admin_user),
    s: Session = Depends(get_session),
):
    owner_user = user
    if owner.strip():
        owner_user = s.scalar(select(User).where(User.email == norm(owner)))
        if owner_user is None:
            owner_user = User(email=norm(owner))
            s.add(owner_user)
            s.flush()
    try:
        acc = create_account(s, owner_user, local, domain, name=name or None, quota_mb=quota_mb)
    except AliasError as e:
        return flash(e.translated())
    return hx_redirect(f"/accounts/{acc.id}")


@router.get("/accounts/{acc_id}", response_class=HTMLResponse)
def account_detail(request: Request, acc_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    acc = own_account(s, acc_id, user)
    st = get_settings()
    return page(request, "account_detail.html", user, acc=acc, host=st.mail_hostname_list[-1])


@router.post("/accounts/{acc_id}/app-passwords", response_class=HTMLResponse)
def app_password_create(request: Request, acc_id: int, name: str = Form(...), user: User = Depends(current_user),
                        s: Session = Depends(get_session)):
    acc = own_account(s, acc_id, user)
    _pw, raw = create_app_password(s, acc, name.strip() or _("Gerät"))
    st = get_settings()
    return page(request, "account_detail.html", user, acc=acc, host=st.mail_hostname_list[-1], new_password=raw)


@router.delete("/app-passwords/{pw_id}", response_class=HTMLResponse)
def app_password_delete(pw_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    pw = s.get(AppPassword, pw_id)
    if pw is None:
        raise HTTPException(404)
    own_account(s, pw.account_id, user)
    s.delete(pw)
    return HTMLResponse("")


@router.post("/accounts/{acc_id}/addresses")
def address_add(acc_id: int, email: str = Form(...), user: User = Depends(current_user), s: Session = Depends(get_session)):
    acc = own_account(s, acc_id, user)
    try:
        add_account_address(s, acc, email)
    except AliasError as e:
        return flash(e.translated())
    return hx_redirect(f"/accounts/{acc.id}")


@router.delete("/account-addresses/{addr_id}", response_class=HTMLResponse)
def address_delete(addr_id: int, user: User = Depends(current_user), s: Session = Depends(get_session)):
    a = s.get(AccountAddress, addr_id)
    if a is None:
        raise HTTPException(404)
    own_account(s, a.account_id, user)
    s.delete(a)
    return HTMLResponse("")


@router.post("/accounts/{acc_id}/settings")
async def account_settings(request: Request, acc_id: int, user: User = Depends(admin_user),
                           s: Session = Depends(get_session)):
    acc = own_account(s, acc_id, user)
    form = await request.form()
    acc.name = (form.get("name") or "").strip() or None
    acc.quota_mb = max(1, int(form.get("quota_mb") or acc.quota_mb))
    acc.enabled = bool(form.get("enabled"))
    return flash(_("Gespeichert"), "ok")


@router.delete("/accounts/{acc_id}")
def account_delete(acc_id: int, user: User = Depends(admin_user), s: Session = Depends(get_session)):
    acc = own_account(s, acc_id, user)
    from ..models import DeletedAlias

    s.add(DeletedAlias(email=acc.email))  # never hand out the address again
    s.delete(acc)
    return hx_redirect("/accounts")


# --- DNS (admin) ---------------------------------------------------------------------

@router.post("/domains/{domain_id}/dns", response_class=HTMLResponse)
def domain_dns(request: Request, domain_id: int, apply: bool = Form(False), user: User = Depends(admin_user),
               s: Session = Depends(get_session)):
    from ..cloudflare import Cloudflare
    from ..dns import reconcile_domain

    d = s.get(Domain, domain_id)
    if d is None:
        raise HTTPException(404)
    st = get_settings()
    if not st.cf_api_token:
        return flash(_("ALIASD_CF_API_TOKEN ist nicht gesetzt"))
    res = reconcile_domain(s, d, Cloudflare(st.cf_api_token), dry_run=not apply)
    return templates_dns(request, user, d, res.__dict__, applied=apply)


def templates_dns(request, user, d, result, applied):
    return page(request, "_dns_result.html", user, d=d, r=result, applied=applied)


@router.post("/domains/{domain_id}/settings")
async def domain_settings(request: Request, domain_id: int, user: User = Depends(admin_user),
                          s: Session = Depends(get_session)):
    d = s.get(Domain, domain_id)
    if d is None:
        raise HTTPException(404)
    form = await request.form()
    d.is_mail_domain = bool(form.get("is_mail_domain"))
    d.is_alias_domain = bool(form.get("is_alias_domain"))
    d.dns_managed = bool(form.get("dns_managed"))
    d.spf_extra = (form.get("spf_extra") or "").strip() or None
    return hx_redirect("/domains")


def dns_status(d: Domain) -> dict | None:
    return json.loads(d.dns_status) if d.dns_status else None
