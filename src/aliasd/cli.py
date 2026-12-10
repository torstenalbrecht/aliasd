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

app = typer.Typer(no_args_is_help=True, help="Self-hosted e-mail alias service for Postfix")


@app.command("init-db")
def cmd_init_db():
    """Create tables (idempotent)."""
    init_db()
    typer.echo("ok")


@app.command("add-domain")
def cmd_add_domain(domain: str, reply_only: bool = typer.Option(False, help="Only for reverse aliases")):
    with session_scope() as s:
        s.add(Domain(domain=domain.lower(), is_alias_domain=not reply_only))
    typer.echo(f"added {domain}")


@app.command("add-user")
def cmd_add_user(email: str, name: str = "", admin: bool = False):
    with session_scope() as s:
        s.add(User(email=norm(email), name=name or None, is_admin=admin))
    typer.echo(f"added {email}")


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
def cmd_api_key(user_email: str, name: str = "cli"):
    with session_scope() as s:
        u = s.scalar(select(User).where(User.email == norm(user_email)))
        if not u:
            raise typer.BadParameter("unknown user")
        _, raw = create_api_key(s, u, name)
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
    typer.echo("DRY RUN – nichts geschrieben. Mit --apply übernehmen." if dry_run else "Import abgeschlossen.")


@app.command("postfix-config")
def cmd_postfix_config(postfix_dir: Path = Path("/etc/postfix")):
    """Write Postfix main.cf/master.cf settings + pgsql lookups (all-in-one image)."""
    from .postfix_setup import apply

    apply(postfix_dir)
    typer.echo(f"postfix config written to {postfix_dir}")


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
