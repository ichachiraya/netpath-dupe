"""Run Alembic migrations programmatically, without needing alembic.ini.

The migration scripts live in probe/storage/alembic/ so they ship with
the package and open_store() can find them wherever it's installed.
"""

from __future__ import annotations

from pathlib import Path
from typing import List

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.autogenerate import compare_metadata
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

SCRIPT_LOCATION = str(Path(__file__).parent / "alembic")


def _config(engine: Engine, conn) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", SCRIPT_LOCATION)
    cfg.set_main_option("sqlalchemy.url", engine.url.render_as_string(hide_password=False))
    # env.py reuses this connection instead of opening its own.
    cfg.attributes["connection"] = conn
    return cfg


def upgrade(engine: Engine, revision: str = "head") -> None:
    with engine.begin() as conn:
        command.upgrade(_config(engine, conn), revision)


def downgrade(engine: Engine, revision: str) -> None:
    with engine.begin() as conn:
        command.downgrade(_config(engine, conn), revision)


def is_current(engine: Engine) -> bool:
    """True if the database is at the latest revision. Read-only."""
    from alembic.script import ScriptDirectory

    heads = set(ScriptDirectory(SCRIPT_LOCATION).get_heads())
    with engine.connect() as conn:
        return set(MigrationContext.configure(conn).get_current_heads()) == heads


def schema_diff(url: str) -> List[tuple]:
    """Differences between the migrated database at url and schema.py
    (empty list = migrations and table definitions agree)."""
    from probe.storage.schema import metadata

    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            return compare_metadata(MigrationContext.configure(conn), metadata)
    finally:
        engine.dispose()
