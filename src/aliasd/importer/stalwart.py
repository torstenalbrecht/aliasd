"""Import from Stalwart Mail Server.

1. Accounts: read via Stalwart's management API (admin credentials).
   Every `individual` principal becomes an account; its first e-mail is
   the primary address, further e-mails become account addresses.
   Domains are created as mail domains with dns_managed = False, so the
   MX does not move before the mail is copied.
2. Mail: `migrate_mail()` copies all folders via IMAP with Dovecot's
   dsync (`doveadm backup -R ... imapc:`). Repeatable: later runs only
   copy what changed, so do it once before and once right after the
   MX switch.

Passwords are not taken over (Stalwart hashes, and clients here use app
passwords anyway).
"""

import subprocess
from collections import Counter

import httpx
from sqlalchemy import select

from ..db import session_scope
from ..models import Account, Domain, User
from ..services import add_account_address, address_taken, create_account, norm


class StalwartAPI:
    def __init__(self, url: str, user: str, password: str, transport=None, verify=True):
        self.http = httpx.Client(base_url=url.rstrip("/"), auth=(user, password), timeout=30,
                                 transport=transport, verify=verify)

    def _get(self, path: str, **params):
        r = self.http.get(path, params=params)
        r.raise_for_status()
        data = r.json()
        if "error" in data and "data" not in data:
            raise RuntimeError(f"Stalwart API {path}: {data['error']}")
        return data["data"]

    def _paged(self, path: str, **params) -> list:
        items, page = [], 1
        while True:
            d = self._get(path, page=page, limit=100, **params)
            batch = d.get("items", []) if isinstance(d, dict) else d
            items += batch
            total = d.get("total", len(items)) if isinstance(d, dict) else len(items)
            if not batch or len(items) >= total:
                return items
            page += 1

    def domains(self) -> list[str]:
        out = []
        for d in self._paged("/api/domain"):
            out.append(d if isinstance(d, str) else d.get("name"))
        return [x for x in out if x]

    def individuals(self) -> list[dict]:
        # v0.11+: ?types=individual returns full objects; older: names only
        items = self._paged("/api/principal", types="individual")
        out = []
        for it in items:
            if isinstance(it, str):
                it = self._get(f"/api/principal/{it}")
            if it.get("type", "individual") == "individual":
                out.append(it)
        return out


def import_accounts(api: StalwartAPI, owner_email: str, dry_run: bool = True) -> Counter:
    stats: Counter = Counter()
    domains = [d.lower() for d in api.domains()]
    people = api.individuals()

    with session_scope() as s:
        owner = s.scalar(select(User).where(User.email == norm(owner_email)))
        if owner is None:
            owner = User(email=norm(owner_email), is_admin=True)
            s.add(owner)
            s.flush()
            stats["users"] += 1

        for name in domains:
            d = s.scalar(select(Domain).where(Domain.domain == name))
            if d is None:
                s.add(Domain(domain=name, is_mail_domain=True, is_alias_domain=False, dns_managed=False))
                stats["domains"] += 1
            elif not d.is_mail_domain:
                d.is_mail_domain = True
                stats["domains_upgraded"] += 1
        s.flush()

        for p in people:
            emails = [norm(e) for e in (p.get("emails") or []) if "@" in e]
            if not emails:
                stats["skipped_no_email"] += 1
                continue
            primary, extra = emails[0], emails[1:]
            acc = s.scalar(select(Account).where(Account.email == primary))
            if acc is None:
                local, dom = primary.split("@", 1)
                quota = int(p.get("quota") or 0)
                acc = create_account(s, owner, local, dom, name=p.get("description") or p.get("name"),
                                     quota_mb=max(1024, quota // (1024 * 1024)) if quota else 10240)
                stats["accounts"] += 1
            for e in extra:
                if not address_taken(s, e):
                    add_account_address(s, acc, e)
                    stats["addresses"] += 1

        if dry_run:
            s.rollback()
    return stats


def doveadm_command(account: str, host: str, user: str, password: str, *, port: int = 993,
                    master_user: str | None = None, ssl_verify: bool = True) -> list[str]:
    opts = {
        "imapc_host": host,
        "imapc_port": str(port),
        "imapc_ssl": "imaps" if port == 993 else "starttls",
        "imapc_ssl_verify": "yes" if ssl_verify else "no",
        "imapc_user": user,
        "imapc_password": password,
        "imapc_features": "rfc822.size fetch-headers",
        "mail_prefetch_count": "20",
        "imapc_list_prefix": "",
    }
    if master_user:
        opts["imapc_master_user"] = master_user
    cmd = ["doveadm"]
    for k, v in opts.items():
        cmd += ["-o", f"{k}={v}"]
    # sync -1 -R: one-way pull from the remote into the local account.
    # Unlike `backup` it never deletes local-only mail (mail delivered to
    # aliasd directly, e.g. via aliases, between import and MX switch).
    return cmd + ["sync", "-1", "-R", "-u", account, "imapc:"]


def migrate_mail(account: str, host: str, user: str, password: str, run=subprocess.run, **kw) -> str:
    proc = run(doveadm_command(account, host, user, password, **kw), capture_output=True, text=True)
    if proc.returncode not in (0, 2):  # 2 = finished, but changes during sync -> run again
        raise RuntimeError((proc.stderr or proc.stdout).strip()[-1000:] or f"doveadm exit {proc.returncode}")
    return "ok" if proc.returncode == 0 else "ok (bitte erneut laufen lassen, Postfach hat sich währenddessen geändert)"
