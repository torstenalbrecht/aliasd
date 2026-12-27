"""aliasd command line."""

import base64
import subprocess
from pathlib import Path

import typer
from sqlalchemy import select

from .config import get_settings
from .db import init_db, session_scope
from .models import Domain, Mailbox, User
from .services import create_api_key, norm

app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False, help="Self-hosted e-mail alias service for Postfix")


@app.command("init-db")
def cmd_init_db():
    """Create or migrate the database schema (idempotent, runs on every start)."""
    typer.echo(init_db())


@app.command("add-domain")
def cmd_add_domain(
    domain: str,
    reply_only: bool = typer.Option(False, help="Only for reverse aliases"),
    mail: bool = typer.Option(False, "--mail", help="Hosts accounts (IMAP mailboxes)"),
    no_aliases: bool = typer.Option(False, help="Do not allow aliases on this domain"),
    dns: bool = typer.Option(True, "--dns/--no-dns", help="Manage DNS records in Cloudflare"),
):
    with session_scope() as s:
        s.add(Domain(domain=domain.lower(), is_alias_domain=not (reply_only or no_aliases),
                     is_mail_domain=mail, dns_managed=dns))
    typer.echo(f"added {domain}")


@app.command("remove-domain")
def cmd_remove_domain(
    domain: str,
    with_aliases: bool = typer.Option(False, help="Also delete all aliases on it (tombstoned, never reused)"),
):
    """Delete a domain. Refuses while accounts, addresses or reverse aliases use it."""
    from .catalog_en import EN
    from .services import USAGE_LABELS, delete_domain

    with session_scope() as s:
        d = s.scalar(select(Domain).where(Domain.domain == domain.lower()))
        if not d:
            raise typer.BadParameter("unknown domain")
        blocking = delete_domain(s, d, with_aliases=with_aliases)
        if blocking:
            s.rollback()
            for k, n in blocking.items():
                typer.echo(f"  {n:>6}  {EN[USAGE_LABELS[k]]}", err=True)
            typer.echo(f"{domain} is still in use – not deleted." +
                       (" (--with-aliases also deletes the aliases)" if "aliases" in blocking else ""), err=True)
            raise typer.Exit(1)
    typer.echo(f"removed {domain}")


@app.command("add-account")
def cmd_add_account(email: str, owner: str = typer.Option(..., help="web login (user e-mail)"),
                    name: str = "", quota_mb: int = 10240):
    """Create a hosted mailbox account."""
    from .services import create_account

    local, domain = norm(email).split("@", 1)
    with session_scope() as s:
        u = s.scalar(select(User).where(User.email == norm(owner)))
        if not u:
            raise typer.BadParameter("unknown owner")
        create_account(s, u, local, domain, name=name or None, quota_mb=quota_mb)
    typer.echo(f"added {email}")


@app.command("app-password")
def cmd_app_password(email: str, name: str = "cli"):
    """Create an IMAP/SMTP app password (printed once)."""
    from .models import Account
    from .services import create_app_password

    with session_scope() as s:
        acc = s.scalar(select(Account).where(Account.email == norm(email)))
        if not acc:
            raise typer.BadParameter("unknown account")
        _, raw = create_app_password(s, acc, name)
    typer.echo(raw)


@app.command("dns")
def cmd_dns(apply: bool = typer.Option(False, "--apply", help="Write changes (default: show plan)")):
    """Reconcile Cloudflare DNS for all managed domains."""
    from .dns import reconcile_all

    with session_scope() as s:
        results = reconcile_all(s, dry_run=not apply)
        if not results:
            typer.echo("ALIASD_CF_API_TOKEN is missing")
        for r in results:
            typer.echo(f"== {r.domain}")
            for a in r.actions:
                typer.echo(f"  {a['action']:7} {a['type']:6} {a['name']}  {a['detail'][:100]}")
            for e in r.errors:
                typer.echo(f"  ERROR {e}")
        if not apply:
            s.rollback()
            typer.echo("(plan – use --apply to write the changes)")


@app.command("cert")
def cmd_cert(quiet: bool = False):
    """Obtain/renew the TLS certificate via Let's Encrypt + Cloudflare DNS-01."""
    from .certs import ensure_certificate

    msg = ensure_certificate()
    if not quiet:
        typer.echo(msg)


@app.command("encrypt-mail")
def cmd_encrypt_mail(
    account: str = typer.Option(None, help="only this account (default: all)"),
    status_only: bool = typer.Option(False, "--status", help="only show how much is still unencrypted"),
    keep_plain: bool = typer.Option(False, help="keep the unencrypted copy as Maildir.plain"),
):
    """Encrypt mail stored before ALIASD_MAIL_CRYPT was switched on (repeatable)."""
    from .mailcrypt import encrypt_account, status
    from .models import Account

    with session_scope() as s:
        emails = [norm(account)] if account else list(s.scalars(select(Account.email).order_by(Account.email)))
    if status_only:
        for email, total, plain in status(emails):
            typer.echo(f"{email}: {total} messages, {plain} unencrypted")
        return
    failed = 0
    for email in emails:
        try:
            typer.echo(f"{email}: {encrypt_account(email, keep_plain=keep_plain)}")
        except RuntimeError as e:
            failed += 1
            typer.echo(f"{email}: ERROR {e}", err=True)
    raise typer.Exit(1 if failed else 0)


@app.command("doctor")
def cmd_doctor(offline: bool = typer.Option(False, help="skip DNS, blocklist and Cloudflare checks")):
    """Check configuration, database, services, certificate, DNS, blocklists, Cloudflare."""
    from .doctor import run

    report = run(offline=offline)
    typer.echo(report.render())
    raise typer.Exit(1 if report.failed else 0)


@app.command("worker")
def cmd_worker():
    """Background jobs: DNS reconcile + certificate renewal."""
    from .worker import run

    run()


@app.command("add-user")
def cmd_add_user(
    email: str,
    name: str = "",
    admin: bool = False,
    password: bool = typer.Option(False, "--password", help="Ask for the password instead of generating one"),
):
    """Create a web user. With local login a password is generated (or asked for)."""
    from .localauth import hash_password, password_problem, random_password

    pw = None
    if password:
        pw = typer.prompt("Password", hide_input=True, confirmation_prompt=True)
        if problem := password_problem(pw):
            raise typer.BadParameter(problem)
    elif get_settings().auth_mode == "local":
        pw = random_password()
    with session_scope() as s:
        s.add(User(email=norm(email), name=name or None, is_admin=admin,
                   password_hash=hash_password(pw) if pw else None))
    typer.echo(f"added {email}")
    if pw and not password:
        typer.echo(f"initial password: {pw}")


@app.command("set-password")
def cmd_set_password(email: str, reset_2fa: bool = typer.Option(False, "--reset-2fa", help="Also remove TOTP and passkeys")):
    """Set a new web password (ends all sessions of that user)."""
    from .localauth import hash_password, password_problem

    pw = typer.prompt("New password", hide_input=True, confirmation_prompt=True)
    if problem := password_problem(pw):
        raise typer.BadParameter(problem)
    with session_scope() as s:
        u = s.scalar(select(User).where(User.email == norm(email)))
        if not u:
            raise typer.BadParameter("unknown user")
        u.password_hash = hash_password(pw)
        if reset_2fa:
            u.totp_secret = u.totp_last = None
            u.passkeys.clear()
    typer.echo("ok")


@app.command("add-mailbox")
def cmd_add_mailbox(user_email: str, mailbox: str, verified: bool = True):
    """Add a mailbox without e-mail verification (admin use)."""
    with session_scope() as s:
        u = s.scalar(select(User).where(User.email == norm(user_email)))
        if not u:
            raise typer.BadParameter("unknown user")
        s.add(Mailbox(user=u, email=norm(mailbox), verified=verified))
    typer.echo(f"added {mailbox}")


@app.command("api-key")
def cmd_api_key(
    user_email: str,
    name: str = "cli",
    preset: str = typer.Option("full", help="bitwarden | extension | read | manage | full"),
    expires_days: int = typer.Option(0, help="0 = never"),
):
    """Create an API key and print it (shown only once)."""
    from .services import SCOPE_PRESETS

    if preset not in SCOPE_PRESETS:
        raise typer.BadParameter(f"preset must be one of {', '.join(SCOPE_PRESETS)}")
    with session_scope() as s:
        u = s.scalar(select(User).where(User.email == norm(user_email)))
        if not u:
            raise typer.BadParameter("unknown user")
        _, raw = create_api_key(s, u, name, scopes=SCOPE_PRESETS[preset][1], expires_days=expires_days or None)
    typer.echo(raw)


@app.command("dkim-dns")
def cmd_dkim_dns(generate: bool = typer.Option(False, help="Generate a new 2048-bit key at the configured path")):
    """Print the DKIM TXT record for the configured key."""
    st = get_settings()
    if not st.dkim_private_key_path:
        raise typer.BadParameter("ALIASD_DKIM_PRIVATE_KEY_PATH not set")
    path = Path(st.dkim_private_key_path)
    if generate:
        if path.exists():
            raise typer.BadParameter(f"{path} exists")
        subprocess.run(["openssl", "genrsa", "-out", str(path), "2048"], check=True, capture_output=True)
        path.chmod(0o600)
    der = subprocess.run(["openssl", "rsa", "-in", str(path), "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout
    typer.echo(f'{st.dkim_selector}._domainkey  TXT  "v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}"')


@app.command("import-simplelogin")
def cmd_import_sl(
    dsn: str = typer.Option(..., help="SimpleLogin DB, e.g. postgresql+psycopg://user:pw@host/simplelogin"),
    alias_domain: list[str] = typer.Option([], help="SL EMAIL_DOMAIN / OTHER_ALIAS_DOMAINS (repeatable)"),
    reply_domain: list[str] = typer.Option([], help="Domains of existing reverse aliases (repeatable)"),
    dry_run: bool = typer.Option(True, "--dry-run/--apply"),
):
    """Import users, mailboxes, aliases, contacts (reverse aliases), API keys."""
    from .importer.simplelogin import run_import

    stats = run_import(dsn, alias_domains=alias_domain, reply_domains=reply_domain, dry_run=dry_run)
    for k, v in stats.items():
        typer.echo(f"{k:>16}: {v}")
    typer.echo("DRY RUN – nothing written. Use --apply to import." if dry_run else "Import finished.")


@app.command("mail-config")
def cmd_mail_config(
    postfix_dir: Path = Path("/etc/postfix"),
    dovecot_dir: Path = Path("/etc/dovecot"),
    rspamd_dir: Path = Path("/etc/rspamd"),
):
    """Write Postfix, Dovecot and rspamd configuration (all-in-one image)."""
    from .mailstack import apply_all

    status = apply_all(postfix_dir, dovecot_dir, rspamd_dir)
    typer.echo(status)
    typer.echo("mail stack configured")


@app.command("wait-db")
def cmd_wait_db(timeout: int = 60):
    """Block until the database accepts connections."""
    import time

    from sqlalchemy import text

    from .db import get_engine

    deadline = time.monotonic() + timeout
    while True:
        try:
            with get_engine().connect() as c:
                c.execute(text("SELECT 1"))
            return
        except Exception as e:
            if time.monotonic() > deadline:
                raise typer.Exit(f"database not reachable: {e}")
            time.sleep(2)


@app.command("import-stalwart")
def cmd_import_stalwart(
    url: str = typer.Option(..., help="Stalwart admin URL, e.g. https://mail.example.com"),
    admin_user: str = typer.Option("admin"),
    admin_password: str = typer.Option(None, help="asked for if neither this nor --api-key is given"),
    api_key: str = typer.Option(None, help="Stalwart API key (Bearer) instead of admin user/password"),
    owner: str = typer.Option(..., help="web login that will own the accounts"),
    dry_run: bool = typer.Option(True, "--dry-run/--apply"),
):
    """Create accounts + domains from Stalwart (domains with DNS automation OFF)."""
    from .importer.stalwart import StalwartAPI, StalwartAPIError, import_accounts

    if not api_key and not admin_password:
        admin_password = typer.prompt("Stalwart admin password", hide_input=True)
    api = StalwartAPI(url, admin_user, admin_password or "", token=api_key)
    try:
        typer.echo(f"Stalwart API: {api.generation}")
        stats = import_accounts(api, owner, dry_run=dry_run)
    except StalwartAPIError as e:
        typer.echo(f"ERROR: {e}", err=True)
        raise typer.Exit(1)
    for k, v in stats.items():
        typer.echo(f"{k:>18}: {v}")
    typer.echo("DRY RUN – nothing written. Use --apply to import." if dry_run else "Import finished.")


@app.command("migrate-mail")
def cmd_migrate_mail(
    host: str = typer.Option(..., help="source IMAP server (Stalwart)"),
    account: str = typer.Option(None, help="single local account"),
    source_user: str = typer.Option(None, help="login on the source (default: same address)"),
    source_password: str = typer.Option(None, help="password on the source"),
    csv: Path = typer.Option(None, help="file with lines: account,source_password[,source_user]"),
    master_user: str = typer.Option(None, help="source master user (then source_password = master secret)"),
    port: int = 993,
    no_verify: bool = typer.Option(False, help="don't verify the source TLS certificate"),
):
    """Copy all mail from the old server into local accounts (repeatable)."""
    from .importer.stalwart import migrate_mail

    jobs = []
    if csv:
        for line in csv.read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                parts = [p.strip() for p in line.split(",")]
                jobs.append((parts[0], parts[2] if len(parts) > 2 and parts[2] else parts[0], parts[1]))
    elif account:
        if not source_password:
            source_password = typer.prompt("Password on the source server", hide_input=True)
        jobs.append((account, source_user or account, source_password))
    else:
        raise typer.BadParameter("give --account or --csv")
    failed = 0
    for acc, user, pw in jobs:
        try:
            msg = migrate_mail(norm(acc), host, user, pw, port=port, master_user=master_user, ssl_verify=not no_verify)
            typer.echo(f"{acc}: {msg}")
        except RuntimeError as e:
            failed += 1
            typer.echo(f"{acc}: ERROR {e}", err=True)
    raise typer.Exit(1 if failed else 0)


@app.command("serve-smtp")
def cmd_serve_smtp():
    """Run the mail handler (Postfix transport target)."""
    from .mail.server import run

    run()


@app.command("serve-web")
def cmd_serve_web(host: str = "0.0.0.0", port: int = 8000):
    import uvicorn

    uvicorn.run("aliasd.web.app:create_app", factory=True, host=host, port=port, proxy_headers=True,
                forwarded_allow_ips="*")


if __name__ == "__main__":
    app()
