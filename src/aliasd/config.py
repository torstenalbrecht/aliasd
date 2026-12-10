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
    random_alias_style: Literal["words", "uuid"] = "words"

    # --- auth -------------------------------------------------------------
    auth_mode: Literal["cloudflare", "oidc", "dev"] = "cloudflare"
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

    @property
    def allowed_email_set(self) -> set[str]:
        return {e.strip().lower() for e in self.allowed_emails.split(",") if e.strip()}

    @property
    def admin_email_set(self) -> set[str]:
        return {e.strip().lower() for e in self.admin_emails.split(",") if e.strip()}


@lru_cache
def get_settings() -> Settings:
    return Settings()
