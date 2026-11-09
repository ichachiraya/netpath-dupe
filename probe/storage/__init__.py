"""Result persistence. Everything outside this package uses only
open_store() and the ResultStore interface -- never a database library.
"""

from __future__ import annotations

from pathlib import Path

from probe.storage.base import DuplicateTargetError, ResultStore, StorageError

__all__ = ["DuplicateTargetError", "ResultStore", "StorageError", "check_schema", "open_store"]

# URL scheme (before any "+driver") -> backend.
_SQL_SCHEMES = {"sqlite", "postgresql"}


def open_store(url: str, migrate: bool = True) -> ResultStore:
    """Open a ResultStore for a database URL, e.g.
    sqlite:///data/pathprobe.db or postgresql://user:pw@host/pathprobe.

    With migrate=True (default) the schema is brought to the latest
    Alembic revision first.
    """
    scheme = url.split(":", 1)[0].split("+", 1)[0].lower() if ":" in url else ""
    if scheme not in _SQL_SCHEMES:
        raise StorageError(
            # Only echo the scheme: the rest of the URL may hold a password.
            f"unsupported storage URL scheme {scheme!r}: expected sqlite:///path/to/file.db "
            "or postgresql://user:password@host/dbname"
        )

    from sqlalchemy.exc import SQLAlchemyError

    from probe.storage import migrations
    from probe.storage.sql import SQLStore

    try:
        if scheme == "sqlite":
            _ensure_sqlite_dir(url)
        store = SQLStore(url)
    except (ImportError, SQLAlchemyError, OSError) as exc:
        # ImportError: e.g. postgresql:// without a driver installed.
        raise StorageError(f"cannot open storage: {_redact(str(exc), url)}") from exc
    if migrate:
        try:
            migrations.upgrade(store.engine)
        except SQLAlchemyError as exc:
            store.close()
            raise StorageError(f"cannot open storage: {_redact(str(exc), url)}") from exc
    return store


def check_schema(store: ResultStore) -> None:
    """Raise StorageError unless the store's schema is up to date.

    For readers that open with migrate=False (e.g. pathprobe-server), so
    an old database gives a clear message instead of failing on the
    first query. Never changes the database.
    """
    engine = getattr(store, "engine", None)
    if engine is None:  # not a SQL backend: nothing to check
        return
    from sqlalchemy.exc import SQLAlchemyError

    from probe.storage import migrations

    try:
        current = migrations.is_current(engine)
    except SQLAlchemyError as exc:
        raise StorageError(f"cannot read storage schema: {_redact(str(exc), engine.url.render_as_string(hide_password=False))}") from exc
    if not current:
        raise StorageError(
            "database schema is older than this pathprobe version; upgrade it once "
            "(open it with pathprobe or pathprobe-scheduler, or pathprobe-server --migrate)"
        )


def _redact(message: str, url: str) -> str:
    """Strip the URL and its password from an error message, so a
    StorageError is always safe to print or log."""
    message = message.replace(url, "<database url>")
    try:
        from sqlalchemy.engine import make_url

        password = make_url(url).password
    except Exception:
        password = None
    if password:
        message = message.replace(str(password), "***")
    return message


def _ensure_sqlite_dir(url: str) -> None:
    # SQLite creates the file but not its directory (e.g. data/).
    from sqlalchemy.engine import make_url

    db = make_url(url).database
    if db and db != ":memory:":
        Path(db).parent.mkdir(parents=True, exist_ok=True)
