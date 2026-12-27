"""Import from a SimpleLogin PostgreSQL database.

Reads (never writes) the SL database. Keeps every reverse alias
(contact.reply_email) verbatim, so threads with existing contacts keep
working after the switch, and keeps SL API keys valid (Bitwarden).

Idempotent: rows that already exist (by e-mail / reply_email) are skipped.
"""

from collections import Counter

from sqlalchemy import create_engine, inspect, select, text

from ..db import session_scope
from ..models import Alias, ApiKey, Contact, DeletedAlias, Domain, Mailbox, User
from ..services import _hash, domain_of, import_api_key, norm

REQUIRED = {
    "users": {"id", "email", "name"},
    "mailbox": {"id", "user_id", "email", "verified", "pgp_public_key", "pgp_finger_print", "disable_pgp"},
    "alias": {"id", "user_id", "email", "enabled", "note", "name", "mailbox_id"},
    "alias_mailbox": {"alias_id", "mailbox_id"},
    "contact": {"id", "alias_id", "website_email", "name", "reply_email", "block_forward"},
}
OPTIONAL = {
    "custom_domain": {"user_id", "domain", "verified"},
    "api_key": {"user_id", "code", "name"},
    "deleted_alias": {"email"},
    "domain_deleted_alias": {"email"},
}


def _check_schema(engine) -> set[str]:
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    for t, cols in REQUIRED.items():
        if t not in tables:
            raise SystemExit(f"SimpleLogin table {t!r} is missing – is this the right database?")
        missing = cols - {c["name"] for c in insp.get_columns(t)}
        if missing:
            raise SystemExit(f"Columns missing in {t}: {sorted(missing)} – check the SL version")
    present = set()
    for t, cols in OPTIONAL.items():
        if t in tables and cols <= {c["name"] for c in insp.get_columns(t)}:
            present.add(t)
    return present


def run_import(dsn: str, alias_domains: list[str], reply_domains: list[str], dry_run: bool = True) -> Counter:
    src = create_engine(dsn)
    optional = _check_schema(src)
    stats: Counter = Counter()

    with src.connect() as sl:
        q = lambda sql: sl.execute(text(sql)).mappings().all()  # noqa: E731
        sl_users = q("SELECT id, email, name FROM users")
        sl_mailboxes = q("SELECT id, user_id, email, verified, pgp_public_key, pgp_finger_print, disable_pgp FROM mailbox")
        sl_aliases = q("SELECT id, user_id, email, enabled, note, name, mailbox_id FROM alias")
        sl_alias_mb = q("SELECT alias_id, mailbox_id FROM alias_mailbox")
        sl_contacts = q("SELECT id, alias_id, website_email, name, reply_email, block_forward FROM contact")
        sl_custom = q("SELECT user_id, domain, verified FROM custom_domain") if "custom_domain" in optional else []
        sl_keys = q("SELECT user_id, code, name FROM api_key") if "api_key" in optional else []
        sl_deleted = [r["email"] for t in ("deleted_alias", "domain_deleted_alias") if t in optional
                      for r in q(f"SELECT email FROM {t}")]

    with session_scope() as s:
        # domains --------------------------------------------------------------
        known = {d.domain: d for d in s.scalars(select(Domain))}
        detected_reply = {domain_of(c["reply_email"]) for c in sl_contacts if c["reply_email"]}

        def ensure_domain(name, is_alias, owner=None):
            name = name.lower()
            if name not in known:
                known[name] = Domain(domain=name, is_alias_domain=is_alias, owner_id=owner, dns_managed=False)
                s.add(known[name])
                stats["domains"] += 1
            return known[name]

        for d in alias_domains:
            ensure_domain(d, True)
        for d in set(reply_domains) | detected_reply:
            ensure_domain(d, False)

        # users ------------------------------------------------------------------
        user_map: dict[int, User] = {}
        for r in sl_users:
            email = norm(r["email"])
            u = s.scalar(select(User).where(User.email == email))
            if not u:
                u = User(email=email, name=r["name"])
                s.add(u)
                stats["users"] += 1
            user_map[r["id"]] = u
        s.flush()

        for r in sl_custom:
            if r["verified"] and r["user_id"] in user_map:
                ensure_domain(r["domain"], True, user_map[r["user_id"]].id)

        # mailboxes ----------------------------------------------------------------
        mb_map: dict[int, Mailbox] = {}
        for r in sl_mailboxes:
            u = user_map.get(r["user_id"])
            if not u:
                continue
            email = norm(r["email"])
            mb = s.scalar(select(Mailbox).where(Mailbox.user_id == u.id, Mailbox.email == email))
            if not mb:
                mb = Mailbox(
                    user=u, email=email, verified=bool(r["verified"]),
                    pgp_public_key=r["pgp_public_key"], pgp_fingerprint=r["pgp_finger_print"],
                    pgp_enabled=bool(r["pgp_finger_print"]) and not r["disable_pgp"],
                )
                s.add(mb)
                stats["mailboxes"] += 1
            mb_map[r["id"]] = mb
        s.flush()

        # aliases --------------------------------------------------------------------
        extra_mb: dict[int, list[int]] = {}
        for r in sl_alias_mb:
            extra_mb.setdefault(r["alias_id"], []).append(r["mailbox_id"])

        alias_map: dict[int, Alias] = {}
        for r in sl_aliases:
            u = user_map.get(r["user_id"])
            if not u:
                continue
            email = norm(r["email"])
            a = s.scalar(select(Alias).where(Alias.email == email))
            if not a:
                mbs = []
                for mid in [r["mailbox_id"], *extra_mb.get(r["id"], [])]:
                    if mid in mb_map and mb_map[mid] not in mbs:
                        mbs.append(mb_map[mid])
                a = Alias(user=u, email=email, enabled=bool(r["enabled"]), note=r["note"], name=r["name"], mailboxes=mbs)
                s.add(a)
                stats["aliases"] += 1
                if domain_of(email) not in known:
                    stats["unknown_domain_aliases"] += 1
            alias_map[r["id"]] = a
        s.flush()

        # contacts / reverse aliases ----------------------------------------------------
        for r in sl_contacts:
            a = alias_map.get(r["alias_id"])
            if not a or not r["reply_email"]:
                continue
            reply = norm(r["reply_email"])
            if s.scalar(select(Contact.id).where(Contact.reply_email == reply)):
                continue
            website = norm(r["website_email"])
            if s.scalar(select(Contact.id).where(Contact.alias_id == a.id, Contact.website_email == website)):
                stats["contacts_dup_skipped"] += 1
                continue
            s.add(Contact(alias=a, website_email=website, name=r["name"], reply_email=reply,
                          blocked=bool(r["block_forward"])))
            stats["contacts"] += 1

        # tombstones + API keys ------------------------------------------------------------
        for email in {norm(e) for e in sl_deleted}:
            if not s.scalar(select(DeletedAlias.id).where(DeletedAlias.email == email)) and \
                    not s.scalar(select(Alias.id).where(Alias.email == email)):
                s.add(DeletedAlias(email=email))
                stats["deleted_aliases"] += 1

        for r in sl_keys:
            u = user_map.get(r["user_id"])
            if u and not s.scalar(select(ApiKey.id).where(ApiKey.key_hash == _hash(r["code"]))):
                import_api_key(s, u, f"SimpleLogin: {r['name'] or 'key'}", r["code"])
                stats["api_keys"] += 1

        if dry_run:
            s.rollback()  # session_scope's commit on exit is then a no-op
    return stats
