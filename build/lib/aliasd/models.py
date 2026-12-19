"""Data model.

Table/column names matter: Postfix queries `domains`, `aliases` and
`contacts` directly (see postfix/*.cf). All e-mail addresses are stored
lower-case.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    LargeBinary,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow():
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


alias_mailboxes = Table(
    "alias_mailboxes",
    Base.metadata,
    Column("alias_id", ForeignKey("aliases.id", ondelete="CASCADE"), primary_key=True),
    Column("mailbox_id", ForeignKey("mailboxes.id", ondelete="CASCADE"), primary_key=True),
)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)  # login identity
    name: Mapped[str | None] = mapped_column(String(200))
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    # local login (ALIASD_AUTH_MODE=local)
    password_hash: Mapped[str | None] = mapped_column(String(255))
    totp_secret: Mapped[str | None] = mapped_column(String(64))
    totp_last: Mapped[int | None] = mapped_column()  # last accepted time step (replay protection)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    mailboxes: Mapped[list["Mailbox"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    aliases: Mapped[list["Alias"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    api_keys: Mapped[list["ApiKey"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    accounts: Mapped[list["Account"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    passkeys: Mapped[list["WebAuthnCredential"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class Domain(Base):
    """A domain Postfix accepts mail for.

    owner_id NULL = shared domain usable by every user.
    is_alias_domain: new aliases may be created on it.
    Reverse-alias domains (reply_domain, old SimpleLogin domains) only
    need a row with is_alias_domain = False so Postfix routes them here.
    """

    __tablename__ = "domains"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), unique=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    is_alias_domain: Mapped[bool] = mapped_column(Boolean, default=True)
    # hosts real accounts (IMAP mailboxes) - may be combined with aliases
    is_mail_domain: Mapped[bool] = mapped_column(Boolean, default=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Cloudflare DNS automation
    dns_managed: Mapped[bool] = mapped_column(Boolean, default=True)
    spf_extra: Mapped[str | None] = mapped_column(String(500))  # e.g. "include:_spf.google.com"
    dns_status: Mapped[str | None] = mapped_column(Text)  # JSON: last reconcile result
    dns_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Account(Base):
    """A real mailbox hosted here (Dovecot), used via IMAP + SMTP submission."""

    __tablename__ = "accounts"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    email: Mapped[str] = mapped_column(String(320), unique=True)
    name: Mapped[str | None] = mapped_column(String(200))
    quota_mb: Mapped[int] = mapped_column(default=10240)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped["User"] = relationship(back_populates="accounts")
    addresses: Mapped[list["AccountAddress"]] = relationship(back_populates="account", cascade="all, delete-orphan")
    app_passwords: Mapped[list["AppPassword"]] = relationship(back_populates="account", cascade="all, delete-orphan")


class AccountAddress(Base):
    """Extra address delivered straight into an account (no rewriting),
    e.g. info@ -> toddi@. Postfix virtual_alias_maps."""

    __tablename__ = "account_addresses"
    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"))
    email: Mapped[str] = mapped_column(String(320), unique=True)

    account: Mapped[Account] = relationship(back_populates="addresses")


class AppPassword(Base):
    """Per-device password for IMAP/SMTP. Only sha256 stored (random 20+ chars);
    Dovecot verifies with a SQL query (see dovecot config)."""

    __tablename__ = "app_passwords"
    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(100))
    hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    account: Mapped[Account] = relationship(back_populates="app_passwords")


class Mailbox(Base):
    """A real inbox that receives forwarded mail and may reply via aliases."""

    __tablename__ = "mailboxes"
    __table_args__ = (UniqueConstraint("user_id", "email"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    email: Mapped[str] = mapped_column(String(320))
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    pgp_public_key: Mapped[str | None] = mapped_column(Text)
    pgp_fingerprint: Mapped[str | None] = mapped_column(String(64))
    pgp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped[User] = relationship(back_populates="mailboxes")


class Alias(Base):
    __tablename__ = "aliases"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    email: Mapped[str] = mapped_column(String(320), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    name: Mapped[str | None] = mapped_column(String(200))  # display name on replies
    note: Mapped[str | None] = mapped_column(Text)
    site: Mapped[str | None] = mapped_column(String(253))  # website the alias was made for
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped[User] = relationship(back_populates="aliases")
    mailboxes: Mapped[list[Mailbox]] = relationship(secondary=alias_mailboxes)
    contacts: Mapped[list["Contact"]] = relationship(back_populates="alias", cascade="all, delete-orphan")


class Contact(Base):
    """A correspondent of an alias. reply_email is the reverse alias."""

    __tablename__ = "contacts"
    __table_args__ = (UniqueConstraint("alias_id", "website_email"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    alias_id: Mapped[int] = mapped_column(ForeignKey("aliases.id", ondelete="CASCADE"))
    website_email: Mapped[str] = mapped_column(String(320))
    name: Mapped[str | None] = mapped_column(String(300))
    reply_email: Mapped[str] = mapped_column(String(320), unique=True)
    blocked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    alias: Mapped[Alias] = relationship(back_populates="contacts")


class DeletedAlias(Base):
    """Tombstone so a deleted alias is never re-created (and Postfix rejects it)."""

    __tablename__ = "deleted_aliases"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)
    deleted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(100))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)  # sha256 hex
    prefix: Mapped[str] = mapped_column(String(12))
    # space separated, see aliasd.services.API_SCOPES; "full" = everything
    scopes: Mapped[str] = mapped_column(String(200), default="full", server_default="full")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user: Mapped[User] = relationship(back_populates="api_keys")


class WebAuthnCredential(Base):
    """Passkey / security key (e.g. YubiKey) for the web login."""

    __tablename__ = "webauthn_credentials"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    credential_id: Mapped[str] = mapped_column(String(1400), unique=True)  # base64url
    public_key: Mapped[bytes] = mapped_column(LargeBinary)
    sign_count: Mapped[int] = mapped_column(default=0)
    name: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user: Mapped["User"] = relationship(back_populates="passkeys")


class EmailLog(Base):
    __tablename__ = "email_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    alias_id: Mapped[int | None] = mapped_column(ForeignKey("aliases.id", ondelete="SET NULL"))
    contact_id: Mapped[int | None] = mapped_column(ForeignKey("contacts.id", ondelete="SET NULL"))
    # forward | reply | bounce | blocked | refused | error
    kind: Mapped[str] = mapped_column(String(20))
    detail: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
