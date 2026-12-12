from contextlib import contextmanager
from functools import lru_cache

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from .config import get_settings


@lru_cache
def get_engine():
    url = get_settings().database_url
    kwargs = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs = {"connect_args": {"check_same_thread": False}}
    return create_engine(url, **kwargs)


@lru_cache
def _factory():
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


@contextmanager
def session_scope():
    s: Session = _factory()()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def get_session():
    """FastAPI dependency."""
    with session_scope() as s:
        yield s


def _alembic_config():
    from importlib import resources

    from alembic.config import Config

    cfg = Config()
    cfg.set_main_option("script_location", str(resources.files("aliasd").joinpath("migrations")))
    return cfg


def _adopt_legacy_schema(engine) -> None:
    """DBs created before migrations existed (create_all): add what is missing,
    then they are stamped as current."""
    from sqlalchemy import inspect, text

    from .models import Base

    Base.metadata.create_all(engine)
    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            have = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name not in have:
                    ddl = col.type.compile(dialect=engine.dialect)
                    conn.execute(text(f'ALTER TABLE {table.name} ADD COLUMN "{col.name}" {ddl}'))


def init_db() -> str:
    """Bring the schema to the newest revision. Returns what was done."""
    from alembic import command
    from sqlalchemy import inspect

    engine = get_engine()
    cfg = _alembic_config()
    tables = set(inspect(engine).get_table_names())
    if "alembic_version" not in tables and "users" in tables:
        _adopt_legacy_schema(engine)
        command.stamp(cfg, "head")
        return "bestehende Datenbank übernommen und auf den neuesten Stand gebracht"
    command.upgrade(cfg, "head")
    return "Datenbank auf dem neuesten Stand"
