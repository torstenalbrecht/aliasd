"""Public endpoints for mail clients and MTA-STS (no login).

Reached through the Cloudflare Tunnel on autoconfig.<domain>,
autodiscover.<domain> and mta-sts.<domain> (records + ingress are created
by the DNS reconciler).
"""

import re
import uuid
from xml.sax.saxutils import escape

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_session
from ..dns import mta_sts_policy
from ..models import Domain
from ..services import norm

router = APIRouter()


def _mail_domain(s: Session, domain: str) -> Domain:
    from sqlalchemy import select

    d = s.scalar(select(Domain).where(Domain.domain == domain.lower(), Domain.active))
    if d is None:
        raise HTTPException(404)
    return d


def _host() -> str:
    return get_settings().mail_hostname_list[-1]  # prefer the "nice" client hostname if set


def _domain_from(request: Request, email: str | None) -> str:
    if email and "@" in email:
        return norm(email).split("@", 1)[1]
    host = (request.headers.get("host") or "").split(":")[0].lower()
    return re.sub(r"^(autoconfig|autodiscover|mta-sts)\.", "", host)


# --- Thunderbird / K-9 / FairEmail --------------------------------------------------

@router.get("/mail/config-v1.1.xml")
@router.get("/.well-known/autoconfig/mail/config-v1.1.xml")
def thunderbird(request: Request, emailaddress: str | None = None, s: Session = Depends(get_session)):
    domain = _domain_from(request, emailaddress)
    _mail_domain(s, domain)
    h = escape(_host())
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="{escape(domain)}">
    <domain>{escape(domain)}</domain>
    <displayName>{escape(domain)}</displayName>
    <incomingServer type="imap">
      <hostname>{h}</hostname><port>993</port><socketType>SSL</socketType>
      <authentication>password-cleartext</authentication><username>%EMAILADDRESS%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>{h}</hostname><port>465</port><socketType>SSL</socketType>
      <authentication>password-cleartext</authentication><username>%EMAILADDRESS%</username>
    </outgoingServer>
    <outgoingServer type="smtp">
      <hostname>{h}</hostname><port>587</port><socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication><username>%EMAILADDRESS%</username>
    </outgoingServer>
  </emailProvider>
</clientConfig>
"""
    return Response(xml, media_type="application/xml")


# --- Outlook (POX autodiscover) -----------------------------------------------------

@router.post("/autodiscover/autodiscover.xml")
@router.post("/Autodiscover/Autodiscover.xml")
async def outlook(request: Request, s: Session = Depends(get_session)):
    body = (await request.body()).decode(errors="replace")
    m = re.search(r"<EMailAddress>([^<]+)</EMailAddress>", body, re.I)
    email = norm(m.group(1)) if m else ""
    _mail_domain(s, _domain_from(request, email))
    h = escape(_host())
    e = escape(email)
    xml = f"""<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <Protocol>
        <Type>IMAP</Type><Server>{h}</Server><Port>993</Port><LoginName>{e}</LoginName>
        <DomainRequired>off</DomainRequired><SPA>off</SPA><SSL>on</SSL><AuthRequired>on</AuthRequired>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type><Server>{h}</Server><Port>465</Port><LoginName>{e}</LoginName>
        <DomainRequired>off</DomainRequired><SPA>off</SPA><SSL>on</SSL><AuthRequired>on</AuthRequired>
        <UsePOPAuth>off</UsePOPAuth><SMTPLast>off</SMTPLast>
      </Protocol>
    </Account>
  </Response>
</Autodiscover>
"""
    return Response(xml, media_type="application/xml")


# --- Apple (configuration profile) ----------------------------------------------------

def mobileconfig(email: str, name: str | None = None) -> bytes:
    h = escape(_host())
    e = escape(email)
    n = escape(name or email)
    domain = email.split("@", 1)[1]
    ident = ".".join(reversed(domain.split(".")))
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>PayloadContent</key><array><dict>
    <key>EmailAccountDescription</key><string>{e}</string>
    <key>EmailAccountName</key><string>{n}</string>
    <key>EmailAccountType</key><string>EmailTypeIMAP</string>
    <key>EmailAddress</key><string>{e}</string>
    <key>IncomingMailServerAuthentication</key><string>EmailAuthPassword</string>
    <key>IncomingMailServerHostName</key><string>{h}</string>
    <key>IncomingMailServerPortNumber</key><integer>993</integer>
    <key>IncomingMailServerUseSSL</key><true/>
    <key>IncomingMailServerUsername</key><string>{e}</string>
    <key>OutgoingMailServerAuthentication</key><string>EmailAuthPassword</string>
    <key>OutgoingMailServerHostName</key><string>{h}</string>
    <key>OutgoingMailServerPortNumber</key><integer>465</integer>
    <key>OutgoingMailServerUseSSL</key><true/>
    <key>OutgoingMailServerUsername</key><string>{e}</string>
    <key>OutgoingPasswordSameAsIncomingPassword</key><true/>
    <key>PayloadDisplayName</key><string>{e}</string>
    <key>PayloadIdentifier</key><string>{ident}.aliasd.mail.{uuid.uuid5(uuid.NAMESPACE_DNS, email)}</string>
    <key>PayloadType</key><string>com.apple.mail.managed</string>
    <key>PayloadUUID</key><string>{uuid.uuid5(uuid.NAMESPACE_URL, 'mail:' + email)}</string>
    <key>PayloadVersion</key><integer>1</integer>
  </dict></array>
  <key>PayloadDisplayName</key><string>E-Mail {e}</string>
  <key>PayloadIdentifier</key><string>{ident}.aliasd.{uuid.uuid5(uuid.NAMESPACE_DNS, email)}</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>{uuid.uuid5(uuid.NAMESPACE_URL, 'profile:' + email)}</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict></plist>
""".encode()


@router.get("/apple.mobileconfig")
def apple(request: Request, email: str, s: Session = Depends(get_session)):
    email = norm(email)
    _mail_domain(s, _domain_from(request, email))
    return Response(mobileconfig(email), media_type="application/x-apple-aspen-config",
                    headers={"Content-Disposition": f'attachment; filename="{email}.mobileconfig"'})


# --- MTA-STS -------------------------------------------------------------------------

@router.get("/.well-known/mta-sts.txt")
def mta_sts(request: Request, s: Session = Depends(get_session)):
    host = (request.headers.get("host") or "").split(":")[0].lower()
    if not host.startswith("mta-sts."):
        raise HTTPException(404)
    domain = host[len("mta-sts."):]
    _mail_domain(s, domain)
    return PlainTextResponse(mta_sts_policy(domain))
