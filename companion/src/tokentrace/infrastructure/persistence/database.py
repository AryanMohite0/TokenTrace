"""SQLite engine, scoped sessions, and Alembic migration helpers."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
COMPANION_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_ALEMBIC_INI = COMPANION_ROOT / "alembic.ini"


def create_sqlite_engine(db_path: Path, *, busy_timeout_ms: int = 5000) -> Engine:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    timeout_sec = max(0.1, busy_timeout_ms / 1000.0)
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"timeout": timeout_sec, "check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _configure_sqlite(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        finally:
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        future=True,
    )


def build_alembic_config(db_path: Path) -> Config:
    cfg = Config(str(DEFAULT_ALEMBIC_INI))
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{Path(db_path).as_posix()}")
    return cfg


def upgrade_database(db_path: Path) -> None:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    cfg = build_alembic_config(db_path)
    command.upgrade(cfg, "head")


def get_schema_status(engine: Engine, db_path: Path) -> dict[str, object]:
    cfg = build_alembic_config(db_path)
    script = ScriptDirectory.from_config(cfg)
    expected_heads = tuple(sorted(script.get_heads()))
    with engine.connect() as conn:
        context = MigrationContext.configure(conn)
        current_heads = tuple(sorted(context.get_current_heads()))
        conn.execute(text("SELECT 1"))
    return {
        "upgraded": bool(expected_heads) and current_heads == expected_heads,
        "current_heads": list(current_heads),
        "expected_heads": list(expected_heads),
    }

