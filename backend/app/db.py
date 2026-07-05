"""Database engine (SQLModel over SQLite for demo-tier).

Hardened-tier (roadmap): SQLCipher-encrypted DB + encrypted evidence dir. The data model
is written now so the encryption swap is a connection-string change, not a rewrite.
"""
from __future__ import annotations

from collections.abc import Iterator

from sqlmodel import Session, SQLModel, create_engine

from app.config import get_settings

_settings = get_settings()
# check_same_thread=False so the in-process worker pool can share the engine.
engine = create_engine(
    _settings.db_url,
    echo=False,
    connect_args={"check_same_thread": False} if _settings.db_url.startswith("sqlite") else {},
)


def init_db() -> None:
    # Import models so SQLModel.metadata is populated before create_all.
    import app.models  # noqa: F401  (registers tables)

    SQLModel.metadata.create_all(engine)


def get_session() -> Iterator[Session]:
    with Session(engine) as session:
        yield session
