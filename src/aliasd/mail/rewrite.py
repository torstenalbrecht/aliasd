"""Header/body rewriting for both directions.

forward: contact -> alias -> mailbox
    From/Reply-To/To/Cc addresses of third parties are replaced with
    reverse aliases so that "reply" and "reply all" route back through us.

reply: mailbox -> reverse alias -> contact
    Only whitelisted headers survive, From becomes the alias, reverse
    aliases are mapped back to real addresses and every trace of the
    mailbox (address, provider Message-ID, Received chain) is removed.
"""

import re
import uuid
from collections.abc import Callable
from email.message import EmailMessage
from email.utils import formataddr, getaddresses

ADDRESS_HEADERS = ("To", "Cc")

STRIP_ON_FORWARD = (
    "DKIM-Signature", "ARC-Seal", "ARC-Message-Signature", "ARC-Authentication-Results",
    "Sender", "Return-Path", "X-Aliasd-Alias",
)

REPLY_WHITELIST = {
    "from", "to", "cc", "subject", "date", "in-reply-to", "references",
    "mime-version", "content-type", "content-transfer-encoding",
    "content-language", "content-disposition", "content-id", "message-id",
    "user-agent", "x-mailer",
}


def addresses(msg: EmailMessage, name: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for h in msg.get_all(name, []) or []:
        try:
            out += [(a.display_name or "", a.addr_spec) for a in h.addresses]
        except Exception:
            out += getaddresses([str(h)])
    return [(n, a.lower()) for n, a in out if a and "@" in a]


def _set(msg: EmailMessage, name: str, value: str | None) -> None:
    del msg[name]
    if value:
        msg[name] = value


def contact_display(name: str, addr: str) -> str:
    at = addr.replace("@", " at ")
    return f"{name} - {at}" if name and name.lower() != addr else at


def first_from(msg: EmailMessage, envelope_from: str) -> tuple[str, str]:
    froms = addresses(msg, "From")
    if froms:
        return froms[0]
    return ("", (envelope_from or "mailer-daemon@unknown").lower())


# --- forward ---------------------------------------------------------------

def rewrite_forward(
    msg: EmailMessage,
    *,
    alias_email: str,
    envelope_from: str,
    reverse_for: Callable[[str, str], str],
    is_ours: Callable[[str], bool],
    loop_marker: str,
) -> None:
    """reverse_for(name, addr) -> reply_email (creates contact if needed)."""
    for h in STRIP_ON_FORWARD:
        del msg[h]

    name, addr = first_from(msg, envelope_from)
    _set(msg, "From", formataddr((contact_display(name, addr), reverse_for(name, addr))))

    reply_to = addresses(msg, "Reply-To")
    if reply_to:
        _set(msg, "Reply-To", ", ".join(
            formataddr((contact_display(n, a), reverse_for(n, a))) for n, a in reply_to
        ))

    for h in ADDRESS_HEADERS:
        lst = addresses(msg, h)
        if not lst:
            continue
        out = []
        for n, a in lst:
            if a == alias_email or is_ours(a):
                out.append(formataddr((n, a)))
            else:
                out.append(formataddr((contact_display(n, a), reverse_for(n, a))))
        _set(msg, h, ", ".join(out))

    lu = msg.get("List-Unsubscribe")
    if lu and "mailto:" in str(lu):
        def sub(m):
            return "mailto:" + reverse_for("", m.group(1).lower()) + (m.group(2) or "")
        _set(msg, "List-Unsubscribe", re.sub(r"mailto:([^?>,\s]+@[^?>,\s]+)(\?[^>,\s]*)?", sub, str(lu)))

    msg["X-Aliasd-Alias"] = alias_email
    msg["X-Aliasd-Loop"] = loop_marker


# --- reply -----------------------------------------------------------------

def rewrite_reply(
    msg: EmailMessage,
    *,
    alias_email: str,
    alias_name: str | None,
    mailbox_emails: set[str],
    resolve_reverse: Callable[[str], tuple[str, str] | None],
) -> None:
    """resolve_reverse(reply_email) -> (name, website_email) or None."""
    replacements: dict[str, str] = {m: alias_email for m in mailbox_emails}

    for h in ADDRESS_HEADERS:
        lst = addresses(msg, h)
        if not lst:
            continue
        out = []
        for n, a in lst:
            real = resolve_reverse(a)
            if real:
                rn, ra = real
                replacements[a] = ra
                out.append(formataddr((rn or "", ra)))
            elif a in mailbox_emails:
                out.append(formataddr((alias_name or "", alias_email)))
            else:
                out.append(formataddr((n, a)))
        _set(msg, h, ", ".join(out))

    for name in set(msg.keys()):
        if name.lower() not in REPLY_WHITELIST:
            del msg[name]

    _set(msg, "From", formataddr((alias_name or "", alias_email)))
    _set(msg, "Message-ID", f"<{uuid.uuid4().hex}@{alias_email.rsplit('@', 1)[1]}>")

    replace_in_body(msg, replacements)


def replace_in_body(msg: EmailMessage, replacements: dict[str, str]) -> None:
    """Replace addresses in text parts (quoted headers like 'On ..., X <ra+..> wrote')."""
    if not replacements or msg.get_content_type() in ("multipart/signed", "multipart/encrypted"):
        return
    pattern = re.compile("|".join(re.escape(k) for k in sorted(replacements, key=len, reverse=True)), re.I)
    for part in msg.walk():
        if part.get_content_maintype() != "text" or part.is_attachment():
            continue
        try:
            content = part.get_content()
        except Exception:
            continue
        new = pattern.sub(lambda m: replacements[m.group(0).lower()], content)
        if new != content:
            part.set_content(new, subtype=part.get_content_subtype(), charset="utf-8")
