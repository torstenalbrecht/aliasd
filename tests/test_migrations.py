"""Schema migrations: fresh install, upgrade, adoption of pre-migration DBs, drift."""

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect, text

from aliasd.db import _alembic_config, get_engine, init_db
from aliasd.models import Base
from alembic.script import ScriptDirectory

HEAD = ScriptDirectory.from_config(_alembic_config()).get_current_head()


def reset():
    eng = get_engine()
    Base.metadata.drop_all(eng)
    with eng.begin() as c:
        c.execute(text("DROP TABLE IF EXISTS alembic_version"))


def version():
    with get_engine().connect() as c:
        return MigrationContext.configure(c).get_current_revision()


def columns(table):
    return {c["name"] for c in inspect(get_engine()).get_columns(table)}


def test_fresh_install_reaches_head():
    reset()
    init_db()
    assert version() == HEAD
    assert "site" in columns("aliases")


def test_upgrade_from_older_revision_keeps_data():
    reset()
    command.upgrade(_alembic_config(), "0001")
    with get_engine().begin() as c:
        c.execute(text("INSERT INTO users (email, is_admin, created_at) VALUES ('old@x.test', true, CURRENT_TIMESTAMP)"))
    assert "site" not in columns("aliases")
    init_db()
    assert version() == HEAD and "site" in columns("aliases")
    with get_engine().connect() as c:
        assert c.execute(text("SELECT email FROM users")).scalar() == "old@x.test"


def test_adopt_database_created_before_migrations():
    """DBs from earlier aliasd builds were created with create_all and have no
    alembic_version table; init-db must add missing columns and stamp them."""
    reset()
    command.upgrade(_alembic_config(), "0001")
    with get_engine().begin() as c:
        c.execute(text("DROP TABLE alembic_version"))
        c.execute(text("ALTER TABLE users DROP COLUMN totp_last"))  # an even older build
        c.execute(text("INSERT INTO users (email, is_admin, created_at) VALUES ('legacy@x.test', false, CURRENT_TIMESTAMP)"))
    msg = init_db()
    assert "übernommen" in msg
    assert version() == HEAD
    assert "totp_last" in columns("users") and "site" in columns("aliases")
    with get_engine().connect() as c:
        assert c.execute(text("SELECT email FROM users")).scalar() == "legacy@x.test"
    init_db()  # idempotent


def test_models_and_migrations_in_sync():
    reset()
    init_db()
    with get_engine().connect() as c:
        diff = compare_metadata(MigrationContext.configure(c), Base.metadata)
    assert diff == [], f"models changed without a migration: {diff}"
