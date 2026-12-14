"""Encryption at rest for mailboxes (Dovecot mail_crypt with a global key).

New mail is encrypted by Dovecot as soon as ALIASD_MAIL_CRYPT=true. Mail that
was stored before stays readable but unencrypted; `aliasd encrypt-mail`
rewrites it:

1. copy the mailbox through Dovecot into Maildir.enc (dsync, hardlinks off,
   so every message is written - and encrypted - anew; UIDs are kept, so
   mail clients do not download everything again)
2. disconnect the user's IMAP sessions, swap Maildir <-> Maildir.enc
3. sync once more from the old copy, to pick up mail delivered meanwhile
4. verify: no plaintext message left, nothing missing -> delete the old copy
"""

import shutil
import subprocess
from pathlib import Path

from .config import get_settings

MAGIC = b"CRYPTED"


def maildir_of(email: str) -> Path:
    local, _, domain = email.partition("@")
    return Path(get_settings().data_dir) / "vmail" / domain / local / "Maildir"


def _messages(maildir: Path):
    if not maildir.is_dir():
        return
    for sub in ("cur", "new"):
        for folder in [maildir, *maildir.glob(".*")]:
            d = folder / sub
            if d.is_dir():
                yield from (f for f in d.iterdir() if f.is_file())


def count(maildir: Path) -> tuple[int, int]:
    """(total, plaintext) messages below a Maildir."""
    total = plain = 0
    for f in _messages(maildir):
        total += 1
        with f.open("rb") as fh:
            if fh.read(len(MAGIC)) != MAGIC:
                plain += 1
    return total, plain


def _doveadm(run, *args):
    p = run(["doveadm", "-o", "maildir_copy_with_hardlinks=no", *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"doveadm {' '.join(args[:3])}: {(p.stderr or p.stdout).strip()[:300]}")
    return p


def encrypt_account(email: str, keep_plain: bool = False, run=subprocess.run) -> str:
    if not get_settings().mail_crypt:
        raise RuntimeError("ALIASD_MAIL_CRYPT=true setzen und den Container neu starten")
    md = maildir_of(email)
    total, plain = count(md)
    if total == 0:
        return "kein Postfach / keine Mails"
    if plain == 0:
        return f"bereits verschlüsselt ({total} Mails)"
    enc, old = md.with_name("Maildir.enc"), md.with_name("Maildir.plain")
    if old.exists():
        raise RuntimeError(f"{old} existiert noch (abgebrochener Lauf?) – prüfen und löschen")
    shutil.rmtree(enc, ignore_errors=True)

    _doveadm(run, "sync", "-1", "-u", email, f"maildir:{enc}")
    copied, still_plain = count(enc)
    if copied < total or still_plain:
        shutil.rmtree(enc, ignore_errors=True)
        raise RuntimeError(f"Kopie unvollständig ({copied}/{total}, {still_plain} unverschlüsselt) – nichts geändert")

    run(["doveadm", "kick", email], capture_output=True)
    md.rename(old)
    enc.rename(md)
    # mail delivered between the copy and the swap is still in the old directory
    _doveadm(run, "sync", "-1", "-R", "-u", email, f"maildir:{old}")

    now_total, now_plain = count(md)
    old_total, _ = count(old)
    run(["doveadm", "quota", "recalc", "-u", email], capture_output=True)
    if now_plain or now_total < old_total:
        return (f"PRÜFEN: {now_total} Mails, {now_plain} unverschlüsselt, alte Kopie ({old_total}) "
                f"liegt in {old}")
    if keep_plain:
        return f"{now_total} Mails verschlüsselt, unverschlüsselte Kopie in {old}"
    shutil.rmtree(old)
    return f"{now_total} Mails verschlüsselt ({plain} umgeschrieben)"


def status(emails: list[str]) -> list[tuple[str, int, int]]:
    return [(e, *count(maildir_of(e))) for e in emails]
