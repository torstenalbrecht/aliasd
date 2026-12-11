"""Business logic shared by mail handler, web UI, API and CLI."""

import hashlib
import secrets
import string
import uuid
from datetime import datetime, timezone
from email.utils import parseaddr
from importlib import resources

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .config import get_settings
from .models import (
    Account,
    AccountAddress,
    Alias,
    ApiKey,
    AppPassword,
    Contact,
    DeletedAlias,
    Domain,
    Mailbox,
    User,
)


class AliasError(ValueError):
    pass


def norm(email: str) -> str:
    return parseaddr(email)[1].strip().lower()


def domain_of(email: str) -> str:
    return email.rsplit("@", 1)[-1].lower()


# --- words -----------------------------------------------------------------

def _load_words():
    adj, noun, cur = [], [], None
    for line in resources.files("aliasd").joinpath("words.txt").read_text().splitlines():
        if line.startswith("#"):
            cur = adj if line == "#adj" else noun
        elif line:
            cur.append(line)
    return adj, noun


_ADJ, _NOUN = _load_words()


def random_local_part() -> str:
    if get_settings().random_alias_style == "uuid":
        return str(uuid.uuid4())
    return f"{secrets.choice(_ADJ)}.{secrets.choice(_NOUN)}{secrets.randbelow(1000):03d}"


# --- domains -----------------------------------------------------------------

def usable_domains(s: Session, user: User) -> list[Domain]:
    return list(
        s.scalars(
            select(Domain)
            .where(Domain.active, Domain.is_alias_domain)
            .where(or_(Domain.owner_id.is_(None), Domain.owner_id == user.id))
            .order_by(Domain.owner_id.is_(None), Domain.domain)
        )
    )


def is_our_domain(s: Session, domain: str) -> bool:
    return s.scalar(select(Domain.id).where(Domain.domain == domain.lower())) is not None


# --- aliases -----------------------------------------------------------------

def address_taken(s: Session, email: str) -> bool:
    return bool(
        s.scalar(select(Alias.id).where(Alias.email == email))
        or s.scalar(select(Account.id).where(Account.email == email))
        or s.scalar(select(AccountAddress.id).where(AccountAddress.email == email))
        or s.scalar(select(DeletedAlias.id).where(DeletedAlias.email == email))
        or s.scalar(select(Contact.id).where(Contact.reply_email == email))
    )


def default_mailboxes(s: Session, user: User) -> list[Mailbox]:
    mbs = [m for m in user.mailboxes if m.verified]
    if not mbs:
        raise AliasError("Kein verifiziertes Postfach vorhanden")
    return mbs[:1]


def create_alias(
    s: Session,
    user: User,
    *,
    domain: str | None = None,
    local_part: str | None = None,
    note: str | None = None,
    mailboxes: list[Mailbox] | None = None,
) -> Alias:
    domains = {d.domain: d for d in usable_domains(s, user)}
    if not domains:
        raise AliasError("Keine Alias-Domain konfiguriert")
    domain = (domain or next(iter(domains))).lower()
    if domain not in domains:
        raise AliasError(f"Domain {domain} ist für dich nicht freigegeben")

    if local_part:
        local_part = local_part.strip().lower()
        allowed = set(string.ascii_lowercase + string.digits + "._-")
        if not local_part or set(local_part) - allowed or local_part.startswith(
            (get_settings().reverse_alias_prefix, get_settings().bounce_prefix)
        ):
            raise AliasError("Ungültiger Alias-Name")
        email = f"{local_part}@{domain}"
        if address_taken(s, email):
            raise AliasError("Adresse ist bereits vergeben oder war schon einmal in Benutzung")
    else:
        for _ in range(20):
            email = f"{random_local_part()}@{domain}"
            if not address_taken(s, email):
                break
        else:  # pragma: no cover
            raise AliasError("Konnte keinen freien Alias erzeugen")

    alias = Alias(user=user, email=email, note=note, mailboxes=mailboxes or default_mailboxes(s, user))
    s.add(alias)
    s.flush()
    return alias


def delete_alias(s: Session, alias: Alias) -> None:
    s.add(DeletedAlias(email=alias.email))
    s.delete(alias)


# --- contacts / reverse aliases -----------------------------------------------

def new_reply_email(s: Session) -> str:
    st = get_settings()
    alphabet = string.ascii_lowercase + string.digits
    while True:
        token = "".join(secrets.choice(alphabet) for _ in range(16))
        email = f"{st.reverse_alias_prefix}{token}@{st.reply_domain}"
        if not address_taken(s, email):
            return email


def get_or_create_contact(s: Session, alias: Alias, website_email: str, name: str | None = None) -> Contact:
    website_email = norm(website_email)
    c = s.scalar(select(Contact).where(Contact.alias_id == alias.id, Contact.website_email == website_email))
    if c:
        if name and not c.name:
            c.name = name
        return c
    c = Contact(alias=alias, website_email=website_email, name=name or None, reply_email=new_reply_email(s))
    s.add(c)
    s.flush()
    return c


# --- API keys ---------------------------------------------------------------

def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_api_key(s: Session, user: User, name: str) -> tuple[ApiKey, str]:
    raw = "ald_" + secrets.token_urlsafe(32)
    k = ApiKey(user=user, name=name, key_hash=_hash(raw), prefix=raw[:10])
    s.add(k)
    s.flush()
    return k, raw


def import_api_key(s: Session, user: User, name: str, raw: str) -> ApiKey:
    """Keep an existing key (e.g. from SimpleLogin) valid."""
    k = ApiKey(user=user, name=name, key_hash=_hash(raw), prefix=raw[:10])
    s.add(k)
    return k


def user_for_api_key(s: Session, raw: str) -> User | None:
    if not raw:
        return None
    k = s.scalar(select(ApiKey).where(ApiKey.key_hash == _hash(raw.strip())))
    if not k:
        return None
    k.last_used_at = datetime.now(timezone.utc)
    return k.user


# --- users ------------------------------------------------------------------

def get_or_provision_user(s: Session, email: str, name: str | None = None) -> User | None:
    st = get_settings()
    email = norm(email)
    u = s.scalar(select(User).where(User.email == email))
    if u is None and email in st.allowed_email_set:
        u = User(email=email, name=name)
        s.add(u)
        s.flush()
    if u is not None and email in st.admin_email_set:
        u.is_admin = True
    return u


# --- hosted accounts ---------------------------------------------------------------

LOCAL_PART_CHARS = set(string.ascii_lowercase + string.digits + "._-")


def _check_local_part(local: str) -> str:
    local = local.strip().lower()
    st = get_settings()
    if not local or set(local) - LOCAL_PART_CHARS or local.startswith((st.reverse_alias_prefix, st.bounce_prefix)):
        raise AliasError("Ungültiger Name")
    return local


def mail_domain(s: Session, domain: str) -> Domain:
    d = s.scalar(select(Domain).where(Domain.domain == domain.lower(), Domain.is_mail_domain, Domain.active))
    if d is None:
        raise AliasError(f"{domain} ist keine Postfach-Domain")
    return d


def create_account(s: Session, user: User, local: str, domain: str, *, name: str | None = None,
                   quota_mb: int = 10240) -> Account:
    d = mail_domain(s, domain)
    email = f"{_check_local_part(local)}@{d.domain}"
    if address_taken(s, email):
        raise AliasError(f"{email} ist bereits vergeben")
    acc = Account(user=user, email=email, name=name, quota_mb=quota_mb)
    s.add(acc)
    # the account is automatically a verified forwarding target for aliases
    if not s.scalar(select(Mailbox).where(Mailbox.user_id == user.id, Mailbox.email == email)):
        s.add(Mailbox(user=user, email=email, verified=True))
    s.flush()
    return acc


def add_account_address(s: Session, acc: Account, email: str) -> AccountAddress:
    email = norm(email)
    if "@" not in email:
        raise AliasError("Ungültige Adresse")
    local, domain = email.split("@", 1)
    mail_domain(s, domain)
    email = f"{_check_local_part(local)}@{domain}"
    if address_taken(s, email):
        raise AliasError(f"{email} ist bereits vergeben")
    a = AccountAddress(account=acc, email=email)
    s.add(a)
    s.flush()
    return a


def is_local_account(s: Session, email: str) -> bool:
    return s.scalar(select(Account.id).where(Account.email == norm(email))) is not None


def create_app_password(s: Session, acc: Account, name: str) -> tuple[AppPassword, str]:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    raw = "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(5))
    p = AppPassword(account=acc, name=name, hash=_hash(raw))
    s.add(p)
    s.flush()
    return p, raw


# --- domain removal ----------------------------------------------------------------

def domain_usage(s: Session, domain: str) -> dict[str, int]:
    """What still lives on a domain (addresses ending in @domain)."""
    like = f"%@{domain.lower()}"
    from sqlalchemy import func

    return {
        "aliases": s.scalar(select(func.count(Alias.id)).where(Alias.email.like(like))) or 0,
        "accounts": s.scalar(select(func.count(Account.id)).where(Account.email.like(like))) or 0,
        "account_addresses": s.scalar(select(func.count(AccountAddress.id)).where(AccountAddress.email.like(like))) or 0,
        "reverse_aliases": s.scalar(select(func.count(Contact.id)).where(Contact.reply_email.like(like))) or 0,
    }


USAGE_LABELS = {
    "aliases": "Aliase",
    "accounts": "Konten",
    "account_addresses": "Zusatzadressen",
    "reverse_aliases": "Reverse-Aliase (laufende Konversationen)",
}


def delete_domain(s: Session, d: Domain, with_aliases: bool = False) -> dict[str, int]:
    """Delete a domain. Refuses while anything still uses it, except aliases
    when with_aliases is set (they are tombstoned like a normal delete).
    Returns the blocking usage (empty dict = deleted)."""
    usage = domain_usage(s, d.domain)
    if with_aliases and usage["aliases"]:
        for a in s.scalars(select(Alias).where(Alias.email.like(f"%@{d.domain}"))):
            delete_alias(s, a)
        s.flush()
        usage = domain_usage(s, d.domain)
    blocking = {k: v for k, v in usage.items() if v}
    if not blocking:
        s.delete(d)
    return blocking
