"""SMTP handler that Postfix delivers to via transport_maps.

Postfix is configured with aliasd_destination_recipient_limit = 1, so
every SMTP transaction carries exactly one recipient and the returned
status maps 1:1 to that recipient (Postfix bounces on 5xx, retries on 4xx).
"""

import asyncio
import email
import logging
from email.message import EmailMessage
from email.policy import SMTP, default

from sqlalchemy import select

from ..config import get_settings
from ..db import session_scope
from ..models import Alias, Contact, DeletedAlias, EmailLog, Mailbox
from ..services import domain_of, get_or_create_contact, is_our_domain, norm
from . import dkim_util, pgp
from .rewrite import first_from, rewrite_forward, rewrite_reply
from .sender import send_mail

log = logging.getLogger("aliasd.smtp")

OK = "250 2.0.0 OK"
UNKNOWN = "550 5.1.1 Recipient address rejected: unknown"
DISABLED = "550 5.1.1 Recipient address rejected: alias disabled"
# Refused replies are logged and dropped with 250: a 5xx after DATA makes
# Postfix bounce to the (forgeable) envelope sender = backscatter.
REFUSED = "250 2.0.0 OK"
TEMPFAIL = "451 4.3.0 Temporary processing error"


class AliasHandler:
    def __init__(self, sender=send_mail, dnsfunc=None):
        self.sender = sender
        self.dnsfunc = dnsfunc  # injectable for tests

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        raw = envelope.original_content or envelope.content
        statuses = [
            await asyncio.to_thread(self.process, envelope.mail_from or "", rcpt, raw)
            for rcpt in envelope.rcpt_tos
        ]
        # worst status wins (recipient limit 1 makes this a no-op in practice)
        return max(statuses, key=lambda s: s[0])

    # ------------------------------------------------------------------

    def process(self, mail_from: str, rcpt: str, raw: bytes) -> str:
        st = get_settings()
        rcpt = norm(rcpt)
        try:
            with session_scope() as s:
                if rcpt.startswith(st.bounce_prefix):
                    return self._bounce(s, rcpt, raw)
                contact = s.scalar(select(Contact).where(Contact.reply_email == rcpt))
                if contact:
                    return self._reply(s, contact, mail_from, raw)
                alias = s.scalar(select(Alias).where(Alias.email == rcpt))
                if alias is None and "+" in rcpt.split("@")[0]:
                    # plus addressing (recipient_delimiter=+): shop+news@ -> shop@
                    local, domain = rcpt.split("@", 1)
                    alias = s.scalar(select(Alias).where(Alias.email == f"{local.split('+')[0]}@{domain}"))
                if alias:
                    return self._forward(s, alias, mail_from, raw)
                if s.scalar(select(DeletedAlias.id).where(DeletedAlias.email == rcpt)):
                    return DISABLED
                return UNKNOWN
        except Exception as e:
            # reason on the same line: the traceback can get lost in container logs
            log.error("processing %s failed: %s: %s", rcpt, type(e).__name__, e, exc_info=True)
            return TEMPFAIL

    # --- inbound: contact -> alias -> mailbox(es) --------------------------

    def _forward(self, s, alias: Alias, mail_from: str, raw: bytes) -> str:
        st = get_settings()
        msg: EmailMessage = email.message_from_bytes(raw, policy=default)

        loop_count = sum(1 for v in msg.get_all("X-Aliasd-Loop", []) if str(v) == st.hostname)
        if loop_count >= 2:
            s.add(EmailLog(alias_id=alias.id, kind="error", detail="mail loop detected"))
            return "554 5.4.6 Mail loop detected"

        if not alias.enabled:
            s.add(EmailLog(alias_id=alias.id, kind="blocked", detail="alias disabled"))
            return OK if st.disabled_alias_action == "drop" else DISABLED

        name, addr = first_from(msg, mail_from)
        sender_contact = get_or_create_contact(s, alias, addr, name)
        if sender_contact.blocked:
            s.add(EmailLog(alias_id=alias.id, contact_id=sender_contact.id, kind="blocked", detail=addr))
            return OK

        mailboxes = [m for m in alias.mailboxes if m.verified]
        if not mailboxes:
            s.add(EmailLog(alias_id=alias.id, kind="error", detail="no verified mailbox"))
            return "550 5.1.1 Alias has no verified mailbox"

        def reverse_for(n: str, a: str) -> str:
            return get_or_create_contact(s, alias, a, n).reply_email

        rewrite_forward(
            msg,
            alias_email=alias.email,
            envelope_from=mail_from,
            reverse_for=reverse_for,
            is_ours=lambda a: is_our_domain(s, domain_of(a)),
            loop_marker=st.hostname,
        )

        envelope_from = f"{st.bounce_prefix}f{alias.id}@{st.reply_domain}"
        for mb in mailboxes:
            out = msg
            if mb.pgp_enabled and mb.pgp_public_key:
                out = pgp.encrypt(msg, mb.pgp_public_key)
            data = dkim_util.sign(out.as_bytes(policy=SMTP), st.reply_domain)
            self.sender(envelope_from, mb.email, data)

        s.add(EmailLog(alias_id=alias.id, contact_id=sender_contact.id, kind="forward", detail=addr))
        log.info("forward %s -> %s (%d mailbox)", addr, alias.email, len(mailboxes))
        return OK

    # --- outbound: mailbox -> reverse alias -> contact ---------------------

    def _reply(self, s, contact: Contact, mail_from: str, raw: bytes) -> str:
        st = get_settings()
        alias = contact.alias
        msg: EmailMessage = email.message_from_bytes(raw, policy=default)
        _, from_addr = first_from(msg, mail_from)

        user_mailboxes = {m.email: m for m in alias.user.mailboxes if m.verified}
        mailbox: Mailbox | None = user_mailboxes.get(from_addr)
        if mailbox is None:
            s.add(EmailLog(alias_id=alias.id, contact_id=contact.id, kind="refused",
                           detail=f"sender {from_addr} is not a mailbox of the alias owner"))
            log.warning("refused reply from %s via %s", from_addr, contact.reply_email)
            return REFUSED

        if st.reply_require_dkim:
            dnsfunc = dkim_util.local_first_dnsfunc(lambda d: is_our_domain(s, d), self.dnsfunc)
            doms = dkim_util.verified_domains(raw, dnsfunc)
            if not any(dkim_util.aligned(d, domain_of(from_addr)) for d in doms):
                s.add(EmailLog(alias_id=alias.id, contact_id=contact.id, kind="refused",
                               detail=f"no aligned DKIM signature for {from_addr} (got {sorted(doms)})"))
                log.warning("refused reply from %s: no aligned DKIM", from_addr)
                return REFUSED

        def resolve(reply_email: str):
            c = s.scalar(select(Contact).where(Contact.reply_email == reply_email))
            return (c.name or "", c.website_email) if c else None

        rewrite_reply(
            msg,
            alias_email=alias.email,
            alias_name=alias.name,
            mailbox_emails=set(user_mailboxes),
            resolve_reverse=resolve,
        )
        data = dkim_util.sign(msg.as_bytes(policy=SMTP), domain_of(alias.email))
        self.sender(alias.email, contact.website_email, data)

        s.add(EmailLog(alias_id=alias.id, contact_id=contact.id, kind="reply", detail=contact.website_email))
        log.info("reply %s -> %s via %s", alias.email, contact.website_email, contact.reply_email)
        return OK

    # --- bounces of forwarded mail -----------------------------------------

    def _bounce(self, s, rcpt: str, raw: bytes) -> str:
        st = get_settings()
        token = rcpt[len(st.bounce_prefix):].split("@", 1)[0]
        alias_id = int(token[1:]) if token[:1] == "f" and token[1:].isdigit() else None
        if alias_id is not None and s.get(Alias, alias_id) is None:
            alias_id = None
        msg = email.message_from_bytes(raw, policy=default)
        s.add(EmailLog(alias_id=alias_id, kind="bounce", detail=str(msg.get("Subject", ""))[:500]))
        log.warning("bounce for alias %s", alias_id)
        return OK
