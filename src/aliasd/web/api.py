"""REST API.

/api/v1/...         own API, response shapes compatible with addy.io
                    (Bitwarden "addy.io" forwarder, addy browser extension basics)
/api/alias/random/new, /api/user_info
                    SimpleLogin-compatible subset (Bitwarden "SimpleLogin"
                    forwarder with self-hosted server URL)
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_session
from ..models import Alias, User
from ..services import (
    AliasError,
    create_alias,
    delete_alias,
    get_or_create_contact,
    norm,
    site_from_text,
    site_label,
    usable_domains,
)
from .auth import api_scope, api_user

router = APIRouter(prefix="/api")


def alias_json(a: Alias) -> dict:
    local, domain = a.email.split("@", 1)
    return {
        "id": a.id,
        "email": a.email,
        "local_part": local,
        "domain": domain,
        "description": a.note,
        "name": a.name,
        "active": a.enabled,
        "enabled": a.enabled,
        "mailboxes": [m.email for m in a.mailboxes],
        "site": a.site,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }


def own_alias(s: Session, user: User, alias_id: int) -> Alias:
    a = s.get(Alias, alias_id)
    if a is None or a.user_id != user.id:
        raise HTTPException(404, "Alias not found")
    return a


# --- own / addy.io compatible ----------------------------------------------------

class AliasCreate(BaseModel):
    domain: str | None = None
    description: str | None = None
    local_part: str | None = None
    format: str | None = None  # addy: random_characters|uuid|random_words|custom (ignored except custom)
    site: str | None = None  # own extension: website the alias is for


class AliasUpdate(BaseModel):
    description: str | None = None
    name: str | None = None
    enabled: bool | None = None


@router.get("/v1/aliases")
def list_aliases(
    site: str | None = Query(None, description="website (URL or host): aliases created for it"),
    search: str | None = Query(None, alias="filter[search]", description="addy.io: substring of address/note/site"),
    user: User = Depends(api_scope("aliases:read")),
    s: Session = Depends(get_session),
):
    q = select(Alias).where(Alias.user_id == user.id)
    if site is not None:
        label = site_label(site)
        if not label:
            return {"data": []}
        q = q.where(Alias.site == label)
    if search:
        like = f"%{search.strip().lower()}%"
        q = q.where(or_(Alias.email.ilike(like), Alias.note.ilike(like), Alias.site.ilike(like)))
    rows = s.scalars(q.order_by(Alias.created_at.desc()))
    return {"data": [alias_json(a) for a in rows]}


@router.post("/v1/aliases", status_code=201)
def api_create_alias(body: AliasCreate, user: User = Depends(api_scope("aliases:create")), s: Session = Depends(get_session)):
    try:
        a = create_alias(
            s, user,
            domain=body.domain,
            local_part=body.local_part if body.format in (None, "custom") else None,
            note=body.description,
            site=body.site or site_from_text(body.description),
        )
    except AliasError as e:
        raise HTTPException(422, str(e))
    return {"data": alias_json(a)}


@router.get("/v1/aliases/{alias_id}")
def get_alias(alias_id: int, user: User = Depends(api_scope("aliases:read")), s: Session = Depends(get_session)):
    return {"data": alias_json(own_alias(s, user, alias_id))}


@router.patch("/v1/aliases/{alias_id}")
def update_alias(alias_id: int, body: AliasUpdate, user: User = Depends(api_scope("aliases:write")), s: Session = Depends(get_session)):
    a = own_alias(s, user, alias_id)
    if body.description is not None:
        a.note = body.description
    if body.name is not None:
        a.name = body.name
    if body.enabled is not None:
        a.enabled = body.enabled
    return {"data": alias_json(a)}


@router.delete("/v1/aliases/{alias_id}", status_code=204)
def api_delete_alias(alias_id: int, user: User = Depends(api_scope("aliases:write")), s: Session = Depends(get_session)):
    delete_alias(s, own_alias(s, user, alias_id))
    return Response(status_code=204)


class ActiveBody(BaseModel):
    id: int


@router.post("/v1/active-aliases")
def activate(body: ActiveBody, user: User = Depends(api_scope("aliases:write")), s: Session = Depends(get_session)):
    a = own_alias(s, user, body.id)
    a.enabled = True
    return {"data": alias_json(a)}


@router.delete("/v1/active-aliases/{alias_id}", status_code=204)
def deactivate(alias_id: int, user: User = Depends(api_scope("aliases:write")), s: Session = Depends(get_session)):
    own_alias(s, user, alias_id).enabled = False
    return Response(status_code=204)


@router.get("/v1/domain-options")
def domain_options(user: User = Depends(api_scope("aliases:read", "aliases:create")), s: Session = Depends(get_session)):
    doms = [d.domain for d in usable_domains(s, user)]
    return {"data": doms, "defaultAliasDomain": doms[0] if doms else None, "defaultAliasFormat": "random_words"}


class ContactCreate(BaseModel):
    email: str
    name: str | None = None


@router.get("/v1/aliases/{alias_id}/contacts")
def list_contacts(alias_id: int, user: User = Depends(api_scope("contacts")), s: Session = Depends(get_session)):
    a = own_alias(s, user, alias_id)
    return {"data": [
        {"id": c.id, "email": c.website_email, "name": c.name, "reverse_alias": c.reply_email, "blocked": c.blocked}
        for c in a.contacts
    ]}


@router.post("/v1/aliases/{alias_id}/contacts", status_code=201)
def create_contact(alias_id: int, body: ContactCreate, user: User = Depends(api_scope("contacts")), s: Session = Depends(get_session)):
    """Create a reverse alias to start a new conversation from the alias."""
    a = own_alias(s, user, alias_id)
    if "@" not in norm(body.email):
        raise HTTPException(422, "invalid email")
    c = get_or_create_contact(s, a, body.email, body.name)
    return {"data": {"id": c.id, "email": c.website_email, "reverse_alias": c.reply_email}}


# --- SimpleLogin compatible subset ------------------------------------------------

class SLRandom(BaseModel):
    note: str | None = None


def sl_alias(a: Alias) -> dict:
    return {
        "id": a.id,
        "email": a.email,
        "alias": a.email,
        "name": a.name,
        "note": a.note,
        "enabled": a.enabled,
        "creation_timestamp": int(a.created_at.timestamp()) if a.created_at else None,
        "mailbox": {"id": a.mailboxes[0].id, "email": a.mailboxes[0].email} if a.mailboxes else None,
        "mailboxes": [{"id": m.id, "email": m.email} for m in a.mailboxes],
    }


@router.post("/alias/random/new", status_code=201)
def sl_random_new(
    body: SLRandom | None = None,
    hostname: str | None = Query(None),
    user: User = Depends(api_scope("aliases:create")),
    s: Session = Depends(get_session),
):
    note = (body.note if body else None) or (f"Erstellt für {hostname}" if hostname else None)
    try:
        a = create_alias(s, user, note=note, site=hostname or site_from_text(body.note if body else None))
    except AliasError as e:
        raise HTTPException(400, str(e))
    return sl_alias(a)


@router.get("/user_info")
def sl_user_info(user: User = Depends(api_user)):
    return {
        "name": user.name or "",
        "email": user.email,
        "is_premium": True,
        "in_trial": False,
        "profile_picture_url": None,
        "max_alias_free_plan": None,
        "server": get_settings().base_url,
    }
