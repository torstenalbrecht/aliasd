"""Configuration, read from environment variables (prefix ALIASD_) or .env."""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ALIASD_", env_file=".env", extra="ignore")

    # --- core -----------------------------------------------------------
    database_url: str = "postgresql+psycopg://aliasd:aliasd@localhost:5432/aliasd"
    base_url: str = "http://localhost:8000"  # public URL of the web UI
    secret_key: str = "change-me"  # sessions + mailbox verification tokens
    hostname: str = "mx01.example.com"  # used in Message-IDs and loop detection

    # --- mail -----------------------------------------------------------
    # Domain that reverse aliases (contacts) live on, e.g. "reply.example.com".
    reply_domain: str = "example.com"
    reverse_alias_prefix: str = "ra+"
    bounce_prefix: str = "bounces+"
    # Handler listens here; Postfix transport_maps points to it.
    smtp_listen_host: str = "0.0.0.0"
    smtp_listen_port: int = 20381
    # Where the handler re-injects rewritten mail (dedicated Postfix smtpd).
    relay_host: str = "127.0.0.1"
    relay_port: int = 10025
    # What happens with mail to a disabled alias: reject (550) or drop (250).
    disabled_alias_action: Literal["reject", "drop"] = "reject"
    # Replies from a mailbox must carry a valid DKIM signature aligned
    # with the mailbox domain (anti-spoofing). Disable only for testing.
    reply_require_dkim: bool = True
    max_message_size: int = 30 * 1024 * 1024

    # --- DKIM signing -----------------------------------------------------
    dkim_private_key_path: str | None = None
    dkim_selector: str = "dkim"

    # --- aliases ----------------------------------------------------------
    random_alias_style: Literal["words", "uuid"] = "words"  # legacy, see alias_pattern
    # Pattern for generated aliases. Placeholders: {site} {adj} {noun} {word}
    # {randomN} (N lowercase letters/digits) {numN} (N digits) {uuid}.
    # {site} = website the alias is for (Bitwarden, API, UI); without a site
    # alias_pattern_no_site is used.  Example: "{site}.{random5}" -> cewe.hd6sm
    alias_pattern: str = ""
    alias_pattern_no_site: str = ""

    # --- auth -------------------------------------------------------------
    # local = users + passwords in aliasd itself (optional TOTP), no external IdP
    # web UI language: auto = from the browser (Accept-Language); users can switch in the UI
    ui_language: Literal["auto", "de", "en"] = "auto"
    auth_mode: Literal["local", "cloudflare", "oidc", "dev"] = "local"
    session_max_age: int = 12 * 3600
    # local login: admins must have TOTP or a passkey before they can do anything else
    require_admin_2fa: bool = True
    password_min_length: int = 12
    # Comma-separated e-mails allowed to auto-provision an account on first login.
    # Empty = only users created via CLI/import can log in.
    allowed_emails: str = ""
    admin_emails: str = ""

    # Cloudflare Access
    cf_team_domain: str = ""  # e.g. "myteam.cloudflareaccess.com"
    cf_access_aud: str = ""  # Application Audience (AUD) tag

    # Generic OIDC (Microsoft Entra ID / Azure AD, Keycloak, ...)
    oidc_metadata_url: str = ""  # Entra: https://login.microsoftonline.com/<tenant>/v2.0/.well-known/openid-configuration
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid email profile"

    dev_user_email: str = "dev@example.com"

    # --- hosted mail (all-in-one image) ------------------------------------------
    data_dir: str = "/data"
    # Extra hostnames clients use (cert SANs), comma separated, e.g. "mail.example.com"
    mail_hostnames: str = ""
    public_ipv4: str = ""  # for the MX host A record
    public_ipv6: str = ""
    redis_host: str = "redis"
    redis_port: int = 6379
    # rspamd asks this resolver (RBLs block shared/public resolvers).
    # Default: the Unbound instance inside the all-in-one container. Empty = system resolver.
    rspamd_resolver: str = "127.0.0.1:5353"
    # Outbound DANE: Postfix verifies TLSA records of receiving servers (enforced TLS
    # with certificate check where published). Needs the container's Unbound as the
    # system resolver; Docker names (db, redis, ...) are forwarded to Docker's DNS.
    outbound_dane: bool = True
    # extra container/host names Unbound forwards to Docker's DNS (comma separated);
    # the hosts of ALIASD_DATABASE_URL and ALIASD_REDIS_HOST are always included
    internal_hosts: str = ""
    # Encrypt mail at rest (Dovecot mail_crypt, global EC key in DATA_DIR/mail-crypt).
    # Protects disks, snapshots and backups - not a running, compromised server.
    # LOSING THE KEY MEANS LOSING ALL ENCRYPTED MAIL: back it up separately.
    mail_crypt: bool = False
    # Read-only PostgreSQL role for Postfix/Dovecot lookups (created on start).
    # Empty = they use the main database user.
    mta_db_user: str = "aliasd_mta"
    # Outgoing limit per authenticated login (stolen app password -> spam).
    # Exceeding it = temporary reject (4xx); 0 disables a limit.
    send_limit_per_hour: int = 200
    send_limit_per_day: int = 1000
    spam_reject_score: float = 15
    spam_header_score: float = 6
    spam_greylist_score: float = 4

    # --- Cloudflare -------------------------------------------------------------
    cf_api_token: str = ""  # Zone:Read, DNS:Edit (+ Account: Cloudflare Tunnel:Edit)
    cf_account_id: str = ""
    cf_tunnel_id: str = ""  # remotely managed tunnel; enables autoconfig/mta-sts hostnames
    cf_tunnel_service: str = "http://localhost:8000"
    dns_reconcile_interval: int = 900
    dmarc_policy: str = "quarantine"
    dmarc_rua: str = ""
    mta_sts_mode: Literal["none", "testing", "enforce"] = "testing"
    # DNSSEC for every zone aliasd manages (Cloudflare signs; the DS record must be
    # entered at the registrar unless Cloudflare is the registrar)
    dnssec: bool = False
    # DANE: TLSA "3 1 1" for _25._tcp.<hostname> from the live certificate.
    # Only effective with a DNSSEC-signed zone; implies dnssec.
    dane: bool = False

    # --- ACME (Let's Encrypt via Cloudflare DNS-01) --------------------------------
    acme_email: str = ""
    acme_staging: bool = False

    @property
    def mail_hostname_list(self) -> list[str]:
        extra = [h.strip().lower() for h in self.mail_hostnames.split(",") if h.strip()]
        return [self.hostname.lower(), *[h for h in extra if h != self.hostname.lower()]]

    @property
    def tls_cert(self) -> str:
        return f"{self.data_dir}/tls/fullchain.pem"

    @property
    def tls_key(self) -> str:
        return f"{self.data_dir}/tls/privkey.pem"

    @property
    def allowed_email_set(self) -> set[str]:
        return {e.strip().lower() for e in self.allowed_emails.split(",") if e.strip()}

    @property
    def admin_email_set(self) -> set[str]:
        return {e.strip().lower() for e in self.admin_emails.split(",") if e.strip()}


@lru_cache
def get_settings() -> Settings:
    return Settings()
