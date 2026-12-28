"""Configuration generator for the all-in-one image: Postfix, Dovecot, rspamd.

Routing (Postfix):
  every active domain          -> virtual_mailbox_domains
  valid recipients             -> virtual_mailbox_maps  (accounts, aliases,
                                  reverse aliases, bounce addresses)
  account extra addresses      -> virtual_alias_maps    (info@ -> toddi@)
  aliases / reverse / bounces  -> transport_maps        -> aliasd handler
  everything else (accounts)   -> virtual_transport     -> Dovecot LMTP

Ports: 25 (MX, rspamd milter), 465/587 (submission, SASL via Dovecot,
sender must belong to the login), 993 (IMAPS), 127.0.0.1:10025 (aliasd
re-injection, no filters).

Extra env for Postfix (not part of Settings, container-only):
  POSTFIX_MYNETWORKS, POSTFIX_RELAYHOST, POSTFIX_RELAYHOST_AUTH,
  POSTFIX_INET_PROTOCOLS, POSTFIX_SPF_CHECK (rspamd checks SPF anyway)
"""

import logging
import os
import subprocess
from pathlib import Path

from sqlalchemy.engine import make_url

from .config import get_settings

VMAIL_UID = 5000

# --- Postfix -----------------------------------------------------------------------

PG_QUERIES = {
    # all domains we receive mail for
    "domains": "SELECT domain FROM domains WHERE domain = '%s' AND active = true",
    # every valid recipient address
    "recipients": (
        "SELECT email FROM accounts WHERE email = '%s' AND enabled = true"
        " UNION SELECT email FROM aliases WHERE email = '%s'{enabled}"
        " UNION SELECT reply_email FROM contacts WHERE reply_email = '%s'"
        " UNION SELECT '%s' WHERE '%s' LIKE '{bounce}%%@%%'"
    ),
    # info@ -> toddi@  (account extra addresses)
    "account-addresses": (
        "SELECT a.email FROM account_addresses x JOIN accounts a ON a.id = x.account_id"
        " WHERE x.email = '%s' AND a.enabled = true"
    ),
    # addresses handled by the aliasd handler (keyed by full address only)
    "transport": (
        "SELECT 'aliasd:[127.0.0.1]:{port}' FROM aliases WHERE email = '%s'"
        " UNION SELECT 'aliasd:[127.0.0.1]:{port}' FROM contacts WHERE reply_email = '%s'"
        " UNION SELECT 'aliasd:[127.0.0.1]:{port}' WHERE '%s' LIKE '{bounce}%%@%%' LIMIT 1"
    ),
    # port 25: our own addresses must never arrive unauthenticated (spoofing)
    "local-senders": (
        "SELECT 'REJECT 5.7.1 Local sender address: use authenticated submission' FROM accounts WHERE email = '%s'"
        " UNION SELECT 'REJECT 5.7.1 Local sender address: use authenticated submission'"
        " FROM account_addresses WHERE email = '%s'"
        " UNION SELECT 'REJECT 5.7.1 Local sender address: use authenticated submission'"
        " FROM aliases WHERE email = '%s' LIMIT 1"
    ),
    # which SASL login may use which sender address: the account itself,
    # its extra addresses, and every alias of the same user (send-as)
    "sender-login": (
        "SELECT email FROM accounts WHERE email = '%s' AND enabled = true"
        " UNION SELECT a.email FROM account_addresses x JOIN accounts a ON a.id = x.account_id WHERE x.email = '%s'"
        " UNION SELECT acc.email FROM aliases al JOIN accounts acc ON acc.user_id = al.user_id"
        " WHERE al.email = '%s' AND acc.enabled = true"
    ),
}


def _env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _db():
    url = make_url(get_settings().database_url)
    host = url.host or "127.0.0.1"
    return {
        "host": "127.0.0.1" if host == "localhost" else host,
        "port": url.port or 5432,
        "user": url.username,
        "password": url.password or "",
        "dbname": url.database,
    }


# Tables Postfix and Dovecot read. Nothing else (users, api_keys, mailboxes,
# email_log, ...) is visible to them.
MTA_TABLES = ("domains", "aliases", "contacts", "accounts", "account_addresses", "app_passwords")
_mta_creds: dict | None = None


def ensure_mta_db_role() -> str:
    """Create/update the read-only role for Postfix/Dovecot. Returns a status line.
    Falls back to the main DB user if the role cannot be managed."""
    import logging
    import re
    import secrets

    from sqlalchemy import text

    from .db import get_engine

    global _mta_creds
    st = get_settings()
    role = st.mta_db_user
    url = make_url(st.database_url)
    if not role or not url.drivername.startswith("postgresql"):
        _mta_creds = None
        return "Postfix/Dovecot use the main DB user"
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise ValueError(f"ALIASD_MTA_DB_USER is invalid: {role!r}")

    pw_file = Path(st.data_dir) / "mta-db-password"
    if pw_file.exists() and re.fullmatch(r"[0-9a-f]{40}", pw_file.read_text().strip()):
        pw = pw_file.read_text().strip()
    else:
        pw = secrets.token_hex(20)
        pw_file.parent.mkdir(parents=True, exist_ok=True)
        pw_file.write_text(pw + "\n")
        pw_file.chmod(0o600)
    try:
        with get_engine().begin() as c:
            if not c.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar():
                # nosemgrep: avoid-sqlalchemy-text
                c.execute(text(f'CREATE ROLE "{role}" LOGIN'))
            # Role statements take no bind parameters. Safe to inline: role and pw are checked
            # above (identifier, hex only), the rest is our own configuration and MTA_TABLES.
            # a new role has no superuser/createdb/createrole rights; setting those
            # attributes explicitly would itself need superuser on PostgreSQL 16
            for stmt in (
                f"ALTER ROLE \"{role}\" WITH LOGIN PASSWORD '{pw}'",
                f'GRANT CONNECT ON DATABASE "{url.database}" TO "{role}"',
                f'GRANT USAGE ON SCHEMA public TO "{role}"',
                f'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM "{role}"',
                f'GRANT SELECT ON {", ".join(MTA_TABLES)} TO "{role}"',
            ):
                c.execute(text(stmt))  # nosemgrep: avoid-sqlalchemy-text
    except Exception as e:
        # only the server's message: the exception text would contain the SQL
        # statement and with it the password
        reason = str(getattr(e, "orig", None) or type(e).__name__).splitlines()[0]
        logging.getLogger("aliasd").warning("read-only DB role %s not possible: %s", role, reason)
        _mta_creds = None
        return f"WARNING: read-only DB role not possible ({reason}), using the main DB user"
    _mta_creds = {"user": role, "password": pw}
    return f"Postfix/Dovecot read the DB as {role} (SELECT only on {len(MTA_TABLES)} tables)"


def _mta_db() -> dict:
    db = _db()
    if _mta_creds:
        db.update(_mta_creds)
    return db


def _write(path: Path, content: str, mode: int = 0o644, group: str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    path.chmod(mode)
    if group:
        try:
            import grp

            os.chown(path, 0, grp.getgrnam(group).gr_gid)
        except (KeyError, PermissionError):
            pass


def write_postfix_maps(postfix_dir: Path) -> None:
    st = get_settings()
    db = _mta_db()
    for name, query in PG_QUERIES.items():
        q = query.format(
            port=st.smtp_listen_port,
            enabled="" if st.disabled_alias_action == "drop" else " AND enabled = true",
            bounce=st.bounce_prefix,
        )
        _write(
            postfix_dir / "aliasd" / f"{name}.cf",
            "# generated by `aliasd mail-config` - do not edit\n"
            f"hosts = inet:{db['host']}:{db['port']}\nuser = {db['user']}\npassword = {db['password']}\n"
            f"dbname = {db['dbname']}\nquery = {q}\n",
            0o640, "postfix",
        )
    # submission privacy: drop the Received header with the client's IP
    _write(postfix_dir / "aliasd" / "submission-header-checks", "/^Received:.*with ESMTPSA/ IGNORE\n")


def postfix_main(postfix_dir: Path) -> dict[str, str]:
    st = get_settings()
    m = {k: f"pgsql:{postfix_dir}/aliasd/{k}.cf" for k in PG_QUERIES}
    conf = {
        "compatibility_level": "3.6",
        "myhostname": st.hostname,
        "myorigin": "$myhostname",
        "mydestination": "localhost",
        "inet_interfaces": "all",
        "inet_protocols": os.environ.get("POSTFIX_INET_PROTOCOLS", "all"),
        "mynetworks": " ".join(["127.0.0.0/8", "[::1]/128", os.environ.get("POSTFIX_MYNETWORKS", "")]).strip(),
        "alias_maps": "",
        "alias_database": "",
        "relay_domains": "",
        "recipient_delimiter": "+",
        "virtual_mailbox_domains": m["domains"],
        "virtual_mailbox_maps": m["recipients"],
        "virtual_alias_maps": m["account-addresses"],
        "virtual_transport": "lmtp:unix:private/dovecot-lmtp",
        "transport_maps": m["transport"],
        "aliasd_destination_recipient_limit": "1",
        "aliasd_destination_concurrency_limit": "10",
        "smtpd_sender_login_maps": m["sender-login"],
        "smtpd_helo_required": "yes",
        "disable_vrfy_command": "yes",
        "smtpd_sender_restrictions": f"reject_non_fqdn_sender, check_sender_access {m['local-senders']}",
        "smtpd_relay_restrictions": "permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination",
        "smtpd_recipient_restrictions": "reject_non_fqdn_recipient, reject_unauth_destination",
        "message_size_limit": str(st.max_message_size),
        "mailbox_size_limit": "0",
        # rspamd: spam scoring, DKIM/SPF/DMARC checks inbound, DKIM signing for submission
        "smtpd_milters": "inet:127.0.0.1:11332",
        "non_smtpd_milters": "",
        "milter_protocol": "6",
        "milter_default_action": "accept",
        "milter_mail_macros": "i {mail_addr} {client_addr} {client_name} {auth_authen}",
        "smtpd_tls_security_level": "may",
        "smtpd_tls_chain_files": f"{st.tls_key}, {st.tls_cert}",
        # Ubuntu's default main.cf sets the snakeoil cert; empty = no legacy warning
        "smtpd_tls_cert_file": "",
        "smtpd_tls_key_file": "",
        "smtpd_tls_mandatory_protocols": ">=TLSv1.2",
        "smtpd_tls_protocols": ">=TLSv1.2",
        "smtpd_tls_loglevel": "1",
        "smtpd_sasl_type": "dovecot",
        "smtpd_sasl_path": "private/auth",
        "smtp_tls_security_level": "may",
        # keep undeliverable mail for two weeks (default 5 days): a broken uplink or
        # firewall must not turn forwarded mail into bounces before anyone notices
        "maximal_queue_lifetime": "14d",
        "bounce_queue_lifetime": "14d",
        "smtp_tls_CAfile": "/etc/ssl/certs/ca-certificates.crt",
        "smtp_tls_loglevel": "1",
        "maillog_file": "/dev/stdout",
        "relayhost": os.environ.get("POSTFIX_RELAYHOST", ""),
    }
    if st.outbound_dane and not conf["relayhost"]:
        # DANE (RFC 7672): TLSA published -> TLS enforced and certificate pinned;
        # no TLSA -> opportunistic as before. Requires a validating resolver (Unbound).
        conf.update({"smtp_dns_support_level": "dnssec", "smtp_tls_security_level": "dane"})
    if os.environ.get("POSTFIX_RELAYHOST_AUTH"):
        conf.update({
            "smtp_sasl_auth_enable": "yes",
            "smtp_sasl_password_maps": f"texthash:{postfix_dir}/aliasd/sasl_passwd",
            "smtp_sasl_security_options": "noanonymous",
            "smtp_tls_security_level": "encrypt",
        })
    return conf


SUBMISSION_OPTS = {
    "smtpd_sasl_auth_enable": "yes",
    "smtpd_tls_auth_only": "yes",
    "smtpd_client_restrictions": "permit_sasl_authenticated,reject",
    "smtpd_sender_restrictions": "reject_non_fqdn_sender,reject_sender_login_mismatch,permit_sasl_authenticated,reject",
    "smtpd_relay_restrictions": "permit_sasl_authenticated,reject",
    "smtpd_recipient_restrictions": "permit_sasl_authenticated,reject",
    "milter_macro_daemon_name": "ORIGINATING",
    "cleanup_service_name": "subcleanup",
}

REINJECT_OPTS = {
    "syslog_name": "postfix/aliasd-reinject",
    "content_filter": "",
    "receive_override_options": "no_unknown_recipient_checks,no_header_body_checks,no_address_mappings,no_milters",
    "smtpd_helo_restrictions": "",
    "smtpd_client_restrictions": "",
    "smtpd_sender_restrictions": "",
    "smtpd_relay_restrictions": "permit_mynetworks,reject",
    "smtpd_recipient_restrictions": "permit_mynetworks,reject",
    "mynetworks": "127.0.0.0/8",
    "smtpd_milters": "",
    "smtpd_tls_security_level": "none",
}


def postfix_master(postfix_dir: Path) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    relay = get_settings().relay_port
    services = {
        "aliasd/unix": "aliasd unix - - n - - smtp",
        f"127.0.0.1:{relay}/inet": f"127.0.0.1:{relay} inet n - n - - smtpd",
        "submission/inet": "submission inet n - n - - smtpd",
        "submissions/inet": "submissions inet n - n - - smtpd",
        "subcleanup/unix": "subcleanup unix n - n - 0 cleanup",
    }
    params = {
        "aliasd/unix": {"syslog_name": "postfix/aliasd"},
        f"127.0.0.1:{relay}/inet": REINJECT_OPTS,
        "submission/inet": {"syslog_name": "postfix/submission", "smtpd_tls_security_level": "encrypt",
                            **SUBMISSION_OPTS},
        "submissions/inet": {"syslog_name": "postfix/submissions", "smtpd_tls_wrappermode": "yes",
                             **SUBMISSION_OPTS},
        "subcleanup/unix": {"header_checks": f"regexp:{postfix_dir}/aliasd/submission-header-checks"},
    }
    return services, params


def apply_postfix(postfix_dir: Path, run=subprocess.run) -> None:
    write_postfix_maps(postfix_dir)
    if auth := os.environ.get("POSTFIX_RELAYHOST_AUTH"):
        _write(postfix_dir / "aliasd" / "sasl_passwd", f"{os.environ['POSTFIX_RELAYHOST']} {auth}\n", 0o600)
    c = ["postconf", "-c", str(postfix_dir)]
    run([*c, "-e", *(f"{k}={v}" for k, v in postfix_main(postfix_dir).items())], check=True)
    services, params = postfix_master(postfix_dir)
    for key, entry in services.items():
        run([*c, "-M", f"{key}={entry}"], check=True)
    for svc, opts in params.items():
        run([*c, "-P", *(f"{svc}/{k}={v}" for k, v in opts.items())], check=True)
    # container: no chroot (simpler sockets, working DNS)
    run([*c, "-F", "*/*/chroot = n"], check=True)


# --- Dovecot -----------------------------------------------------------------------

def dovecot_sql() -> str:
    db = _mta_db()
    pw = db["password"].replace("\\", "\\\\").replace("'", "\\'")
    vmail = f"{get_settings().data_dir}/vmail"
    return f"""# generated by `aliasd mail-config` - do not edit
driver = pgsql
connect = host={db['host']} port={db['port']} dbname={db['dbname']} user={db['user']} password='{pw}'
default_pass_scheme = PLAIN

# App passwords are random and stored as sha256(hex). The query only returns
# a row if the entered password (%w) hashes to a stored app password of an
# enabled account - Dovecot then compares the returned PLAIN value with it.
password_query = SELECT a.email AS user, '%w' AS password \\
  FROM accounts a JOIN app_passwords p ON p.account_id = a.id \\
  WHERE a.email = '%u' AND a.enabled = true \\
    AND p.hash = encode(sha256(convert_to('%w', 'UTF8')), 'hex') LIMIT 1

user_query = SELECT '{vmail}/%d/%n' AS home, {VMAIL_UID} AS uid, {VMAIL_UID} AS gid, \\
  '*:storage=' || quota_mb || 'M' AS quota_rule \\
  FROM accounts WHERE email = '%u' AND enabled = true

iterate_query = SELECT email AS user FROM accounts WHERE enabled = true
"""


def _ipv6_available() -> bool:
    import socket

    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


def dovecot_conf(dovecot_dir: Path) -> str:
    st = get_settings()
    listen = "*, ::" if _ipv6_available() else "*"
    return f"""# generated by `aliasd mail-config` - do not edit
protocols = imap lmtp
listen = {listen}
log_path = /dev/stderr
info_log_path = /dev/stdout
auth_mechanisms = plain login
auth_username_format = %Lu
disable_plaintext_auth = yes
recipient_delimiter = +
postmaster_address = postmaster@{st.hostname}
hostname = {st.hostname}

ssl = required
ssl_cert = <{st.tls_cert}
ssl_key = <{st.tls_key}
ssl_min_protocol = TLSv1.2
ssl_prefer_server_ciphers = yes

mail_location = maildir:~/Maildir
mail_uid = {VMAIL_UID}
mail_gid = {VMAIL_UID}
first_valid_uid = {VMAIL_UID}
last_valid_uid = {VMAIL_UID}
mail_plugins = $mail_plugins quota{" mail_crypt" if st.mail_crypt else ""}

namespace inbox {{
  inbox = yes
  separator = /
  mailbox Drafts {{
    special_use = \\Drafts
    auto = subscribe
  }}
  mailbox Sent {{
    special_use = \\Sent
    auto = subscribe
  }}
  mailbox Junk {{
    special_use = \\Junk
    auto = subscribe
  }}
  mailbox Trash {{
    special_use = \\Trash
    auto = subscribe
  }}
  mailbox Archive {{
    special_use = \\Archive
    auto = subscribe
  }}
}}

passdb {{
  driver = sql
  args = {dovecot_dir}/aliasd-sql.conf.ext
}}
userdb {{
  driver = sql
  args = {dovecot_dir}/aliasd-sql.conf.ext
}}

service imap-login {{
  inet_listener imap {{
    port = 0
  }}
  inet_listener imaps {{
    port = 993
    ssl = yes
  }}
}}
service pop3-login {{
  inet_listener pop3 {{
    port = 0
  }}
  inet_listener pop3s {{
    port = 0
  }}
}}
service lmtp {{
  unix_listener /var/spool/postfix/private/dovecot-lmtp {{
    mode = 0600
    user = postfix
    group = postfix
  }}
}}
service auth {{
  unix_listener /var/spool/postfix/private/auth {{
    mode = 0660
    user = postfix
    group = postfix
  }}
  unix_listener auth-userdb {{
    mode = 0600
    user = vmail
  }}
}}

protocol lmtp {{
  mail_plugins = $mail_plugins sieve
}}
protocol imap {{
  mail_plugins = $mail_plugins imap_quota
  mail_max_userip_connections = 30
}}

plugin {{
  quota = count:User quota
  quota_vsizes = yes
  quota_rule = *:storage=10G
  quota_grace = 10%%
{mail_crypt_plugin()}  sieve = file:~/sieve;active=~/.dovecot.sieve
  sieve_before = {dovecot_dir}/sieve/spam-to-junk.sieve
}}
""".replace("%%", "%")


SPAM_SIEVE = """require ["fileinto"];
# rspamd adds "X-Spam: Yes" above the add_header score
if header :is "X-Spam" "Yes" {
  fileinto "Junk";
  stop;
}
"""


def mail_crypt_dir() -> Path:
    return Path(get_settings().data_dir) / "mail-crypt"


def mail_crypt_plugin() -> str:
    if not get_settings().mail_crypt:
        return ""
    d = mail_crypt_dir()
    return (f"  mail_crypt_global_private_key = <{d}/private.pem\n"
            f"  mail_crypt_global_public_key = <{d}/public.pem\n"
            "  mail_crypt_save_version = 2\n")


def ensure_mail_crypt_key() -> bool:
    """Create the global EC key (P-256) once. Returns True if it was created."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    d = mail_crypt_dir()
    priv, pub = d / "private.pem", d / "public.pem"
    if priv.exists():
        if not pub.exists():
            key = serialization.load_pem_private_key(priv.read_bytes(), None)
            pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                          serialization.PublicFormat.SubjectPublicKeyInfo))
        return False
    d.mkdir(parents=True, exist_ok=True)
    # owner only; a directory needs the x bit
    os.chmod(d, 0o700)  # nosemgrep: insecure-file-permissions
    # P-256 is Dovecot's documented curve for mail_crypt and still a NIST-approved one
    key = ec.generate_private_key(ec.SECP256R1())  # nosemgrep: insufficient-ec-key-size
    fd = os.open(priv, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    return True


def apply_dovecot(dovecot_dir: Path, run=subprocess.run) -> None:
    if get_settings().mail_crypt and ensure_mail_crypt_key():
        logging.getLogger("aliasd").warning("mail_crypt: new key %s/private.pem - BACK IT UP NOW (without it encrypted "
                    "mail cannot be read)", mail_crypt_dir())
    _write(dovecot_dir / "aliasd-sql.conf.ext", dovecot_sql(), 0o640, "dovecot")
    _write(dovecot_dir / "dovecot.conf", dovecot_conf(dovecot_dir))
    sieve = dovecot_dir / "sieve" / "spam-to-junk.sieve"
    _write(sieve, SPAM_SIEVE)
    run(["sievec", str(sieve)], check=True)
    vmail = Path(get_settings().data_dir) / "vmail"
    vmail.mkdir(parents=True, exist_ok=True)
    try:
        os.chown(vmail, VMAIL_UID, VMAIL_UID)
    except PermissionError:
        pass


# --- rspamd ------------------------------------------------------------------------

def rspamd_ratelimit() -> str:
    """Per-login send limit; only authenticated mail has a user, so inbound
    mail is never limited. One rate per window: rspamd 3.8 keys a rate by its
    selector *value* only, so each window gets its own suffix (append) - else
    hour and day would share one counter."""
    st = get_settings()
    rates = []
    for name, n, window in (("hour", st.send_limit_per_hour, "1h"), ("day", st.send_limit_per_day, "1d")):
        if n > 0:
            rates.append(
                f'  aliasd_login_{name} = {{\n    selector = "user.lower.append(\\":{name}\\")";\n'
                f'    bucket = {{ burst = {n}; rate = "{n} / {window}"; }};\n  }}'
            )
    if not rates:
        return "enabled = false;\n"
    return (
        "rates {\n" + "\n".join(rates) + "\n}\n"
        'info_symbol = "ALIASD_RATELIMIT";\n'
        'message = "Send limit reached for this account, try again later";\n'
    )


def rspamd_files() -> dict[str, str]:
    st = get_settings()
    return {
        "ratelimit.conf": rspamd_ratelimit(),
        "worker-proxy.inc": (
            'milter = yes;\ntimeout = 120s;\nbind_socket = "127.0.0.1:11332";\n'
            'upstream "local" {\n  default = yes;\n  self_scan = yes;\n}\n'
        ),
        "worker-normal.inc": 'bind_socket = "127.0.0.1:11333";\n',
        "worker-controller.inc": 'bind_socket = "127.0.0.1:11334";\n',
        "redis.conf": f'servers = "{st.redis_host}:{st.redis_port}";\n',
        "actions.conf": (
            f"reject = {st.spam_reject_score};\nadd_header = {st.spam_header_score};\n"
            f"greylist = {st.spam_greylist_score};\n"
        ),
        # only sign mail from authenticated submission users - never "local"
        # IPs (Docker NAT could make external mail look local)
        "dkim_signing.conf": (
            f'enabled = true;\npath = "{st.dkim_private_key_path}";\nselector = "{st.dkim_selector}";\n'
            "sign_authenticated = true;\nsign_local = false;\nsign_inbound = false;\n"
            'use_domain = "header";\nallow_username_mismatch = true;\nallow_hdrfrom_mismatch = false;\n'
            "use_esld = false;\n"
        ),
        "arc.conf": "enabled = false;\n",
        "milter_headers.conf": (
            'use = ["x-spamd-bar", "x-spam-level", "authentication-results"];\n'
            "authenticated_headers = [];\nextended_spam_headers = false;\n"
        ),
        # own recursive resolver: Spamhaus, DNSWL, URIBL refuse shared/public resolvers
        "options.inc": 'local_addrs = "127.0.0.0/8, ::1";\n' + (
            f'dns {{\n  nameserver = ["{st.rspamd_resolver}"];\n}}\n' if st.rspamd_resolver else ""),
        "logging.inc": 'type = "console";\nlevel = "notice";\n',
    }


def apply_rspamd(rspamd_dir: Path) -> None:
    for name, content in rspamd_files().items():
        _write(rspamd_dir / "local.d" / name, content)
    # options/logging live in override.d to replace package defaults
    for name in ("options.inc", "logging.inc"):
        _write(rspamd_dir / "override.d" / name, rspamd_files()[name])
        (rspamd_dir / "local.d" / name).unlink(missing_ok=True)
    key = Path(get_settings().dkim_private_key_path or "")
    if key.is_file():
        try:
            import grp

            os.chown(key, os.stat(key).st_uid, grp.getgrnam("_rspamd").gr_gid)
            key.chmod(0o440)
        except (KeyError, PermissionError):
            pass


# --- Unbound (local recursive resolver for rspamd) -----------------------------------

DOCKER_RESOLV = Path("/etc/resolv.conf.docker")


def _host_of(value: str) -> str:
    from urllib.parse import urlsplit

    host = urlsplit(value).hostname if "://" in value else value
    return (host or "").strip()


def internal_hosts() -> list[str]:
    """Names Unbound hands to Docker's DNS: compose services are not in public DNS."""
    import ipaddress

    st = get_settings()
    names = [_host_of(st.database_url), st.redis_host, *st.internal_hosts.split(","), "host.docker.internal"]
    out = []
    for n in (x.strip().rstrip(".").lower() for x in names):
        if not n or n == "localhost" or n in out:
            continue
        try:
            ipaddress.ip_address(n)
            continue
        except ValueError:
            out.append(n)
    return out


def docker_nameservers(path: Path = DOCKER_RESOLV) -> list[str]:
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return ["127.0.0.11"]
    ns = [ln.split()[1] for ln in lines if ln.startswith("nameserver") and len(ln.split()) > 1]
    return [n for n in ns if not n.startswith("127.0.0.1") or n == "127.0.0.11"] or ["127.0.0.11"]


def unbound_conf(docker_resolv: Path = DOCKER_RESOLV) -> str:
    st = get_settings()
    host, _, port = (st.rspamd_resolver or "127.0.0.1:5353").rpartition(":")
    ifaces = [f"{host}@{port}"]
    forwards = ""
    if st.outbound_dane:
        # also the container's system resolver (Postfix DANE needs validated answers)
        if f"{host}@{port}" != "127.0.0.1@53":
            ifaces.append("127.0.0.1@53")
        ns = docker_nameservers(docker_resolv)
        for name in internal_hosts():
            forwards += f'forward-zone:\n  name: "{name}."\n' + "".join(f"  forward-addr: {a}\n" for a in ns)
    insecure = "".join(f'  domain-insecure: "{n}."\n' for n in (internal_hosts() if forwards else []))
    iface_lines = "".join(f"  interface: {i}\n" for i in ifaces)
    return f"""# generated by `aliasd mail-config` - do not edit
# Recursive, validating resolver: DNS blocklists (Spamhaus, DNSWL, URIBL) refuse
# queries from shared resolvers, and Postfix needs DNSSEC-validated answers for DANE.
server:
{iface_lines}  access-control: 127.0.0.0/8 allow
  do-ip6: {"yes" if _ipv6_available() else "no"}
  do-not-query-localhost: no
  root-hints: "/usr/share/dns/root.hints"
  auto-trust-anchor-file: "/var/lib/unbound/root.key"
  username: "unbound"
  chroot: ""
  directory: "/etc/unbound"
  use-syslog: no
  logfile: ""
  verbosity: 0
  num-threads: 1
  qname-minimisation: yes
  prefetch: yes
  hide-identity: yes
  hide-version: yes
{insecure}{forwards}remote-control:
  control-enable: no
"""


def apply_unbound(unbound_dir: Path) -> None:
    _write(unbound_dir / "unbound.conf", unbound_conf())


def apply_all(postfix_dir=Path("/etc/postfix"), dovecot_dir=Path("/etc/dovecot"),
              rspamd_dir=Path("/etc/rspamd"), run=subprocess.run, unbound_dir=Path("/etc/unbound"),
              manage_role: bool = True) -> str:
    status = ensure_mta_db_role() if manage_role else ""
    apply_postfix(postfix_dir, run)
    apply_dovecot(dovecot_dir, run)
    apply_rspamd(rspamd_dir)
    if get_settings().rspamd_resolver.startswith("127.0.0.1:") and unbound_dir.exists():
        apply_unbound(unbound_dir)
    return status
