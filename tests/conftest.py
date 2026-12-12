import base64
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

TMP = Path(tempfile.mkdtemp(prefix="aliasd-test-"))
KEY = TMP / "dkim.key"
subprocess.run(["openssl", "genrsa", "-out", str(KEY), "2048"], check=True, capture_output=True)
PUB_DER = subprocess.run(
    ["openssl", "rsa", "-in", str(KEY), "-pubout", "-outform", "DER"], check=True, capture_output=True
).stdout
DKIM_TXT = b"v=DKIM1; k=rsa; p=" + base64.b64encode(PUB_DER)

os.environ.setdefault("ALIASD_DATABASE_URL", f"sqlite:///{TMP}/test.db")
os.environ.update(
    ALIASD_REPLY_DOMAIN="reply.test",
    ALIASD_HOSTNAME="mx.test",
    ALIASD_DKIM_PRIVATE_KEY_PATH=str(KEY),
    ALIASD_DKIM_SELECTOR="sel",
    ALIASD_AUTH_MODE="dev",
    ALIASD_DEV_USER_EMAIL="t@owner.test",
    ALIASD_SECRET_KEY="test",
)


def dnsfunc(name, timeout=5):
    """Every *._domainkey.* lookup returns our test key (mailbox + our own)."""
    return DKIM_TXT if b"._domainkey." in name else None


@pytest.fixture(autouse=True)
def fresh_db():
    from aliasd.db import get_engine, init_db
    from aliasd.models import Base

    from sqlalchemy import text

    Base.metadata.drop_all(get_engine())
    with get_engine().begin() as c:
        c.execute(text("DROP TABLE IF EXISTS alembic_version"))
    init_db()
    yield


@pytest.fixture
def world():
    """User with verified mailbox, shared alias domain, one alias."""
    from aliasd.db import session_scope
    from aliasd.models import Domain, Mailbox, User
    from aliasd.services import create_alias

    with session_scope() as s:
        u = User(email="t@owner.test", name="T")
        s.add(u)
        s.add_all([Domain(domain="alias.test"), Domain(domain="reply.test", is_alias_domain=False)])
        s.add(Mailbox(user=u, email="me@mailbox.test", verified=True))
        s.flush()
        a = create_alias(s, u, domain="alias.test", local_part="shop")
        return {"user_id": u.id, "alias": a.email}


class Outbox(list):
    def __call__(self, env_from, rcpt, data):
        self.append((env_from, rcpt, data))


@pytest.fixture
def outbox():
    return Outbox()
