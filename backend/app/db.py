"""Configures the PostgreSQL SQLAlchemy engine, session helper, schema migrations, and demo seed data.

Requires PostgreSQL via SQLAlchemy 2 + psycopg3 (configured by DATABASE_URL).
"""

from collections.abc import Generator
from functools import lru_cache
import json
from pathlib import Path
from typing import Any

from fastapi import Request
from sqlalchemy import Engine, create_engine, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.config import normalize_postgres_url
from app.models import Base, InternalSecret, Invoice, Order, SupportTicket, User

MANAGED_TABLES = (
    "audit_logs",
    "approval_requests",
    "threat_memory",
    "pinned_tools",
    "orders",
    "users",
    "invoices",
    "support_tickets",
    "internal_secrets",
    "emails",
)

_SEED_DATA_PATH = Path(__file__).resolve().parent.parent / "artifacts" / "seed_data.json"
_SEED_TABLES: tuple[tuple[str, type[Any]], ...] = (
    ("DEMO_ORDERS", Order),
    ("DEMO_USERS", User),
    ("DEMO_INVOICES", Invoice),
    ("DEMO_TICKETS", SupportTicket),
    ("DEMO_INTERNAL_SECRETS", InternalSecret),
)
_SEED_KEYS = frozenset(name for name, _ in _SEED_TABLES)


@lru_cache(maxsize=1)
def _load_seed_data() -> dict[str, list[dict[str, Any]]]:
    """Lazily load and cache demo seed rows from backend/artifacts/seed_data.json."""
    return json.loads(_SEED_DATA_PATH.read_text(encoding="utf-8"))


def __getattr__(name: str) -> Any:
    if name in _SEED_KEYS:
        return _load_seed_data()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def create_db_engine(database_url: str) -> Engine:
    """Create a pooled PostgreSQL SQLAlchemy engine using psycopg3."""
    pg_url = normalize_postgres_url(database_url)
    return create_engine(
        pg_url,
        pool_size=4,
        max_overflow=8,
        pool_recycle=1800,
        pool_pre_ping=True,
    )


def make_session_factory(database_url: str) -> sessionmaker[Session]:
    """Build a SQLAlchemy session factory bound to the database URL."""
    return sessionmaker(bind=create_db_engine(database_url), autocommit=False, autoflush=False)


def get_db(request: Request) -> Generator[Session, None, None]:
    """Open one DB session per HTTP request and close it when done."""
    db = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def seed_orders(db: Session) -> int:
    """Insert demo orders, users, invoices, support tickets, and internal secrets if empty."""
    seed_data = _load_seed_data()
    inserted = 0
    for key, model in _SEED_TABLES:
        if db.scalar(select(model.id).limit(1)) is None:
            rows = seed_data[key]
            db.add_all([model(**row) for row in rows])
            inserted += len(rows)
    if inserted:
        db.commit()
    return inserted


def reset_table_sequences(db: Session, tables: tuple[str, ...] = MANAGED_TABLES) -> None:
    """Reset PostgreSQL serial IDs back to 1 when clearing sandbox tables."""
    valid = [name for name in tables if name in MANAGED_TABLES]
    if not valid:
        return
    for name in valid:
        db.execute(
            text(
                "SELECT setval(pg_get_serial_sequence(:tbl, 'id'), 1, false) "
                "WHERE pg_get_serial_sequence(:tbl, 'id') IS NOT NULL"
            ),
            {"tbl": name},
        )


_COLUMN_MIGRATIONS: dict[str, tuple[tuple[str, str], ...]] = {
    "audit_logs": (
        ("risk_score", "INTEGER NOT NULL DEFAULT 0"),
        ("detection_layer", "VARCHAR(40) NOT NULL DEFAULT 'deterministic'"),
        ("risk_breakdown", "TEXT NOT NULL DEFAULT '{}'"),
    ),
    "approval_requests": (
        ("risk_score", "INTEGER NOT NULL DEFAULT 0"),
        ("risk_breakdown", "TEXT NOT NULL DEFAULT '{}'"),
    ),
    "threat_memory": (
        ("label", "VARCHAR(16) NOT NULL DEFAULT 'threat'"),
    ),
}


def _ensure_missing_columns(db: Session) -> None:
    """Idempotently add new columns and indexes to existing tables."""
    bind = db.get_bind()
    inspector = inspect(bind)
    existing_tables = set(inspector.get_table_names())
    altered = False

    for table, columns in _COLUMN_MIGRATIONS.items():
        if table not in existing_tables:
            continue
        present = {col["name"] for col in inspector.get_columns(table)}
        for col_name, col_ddl in columns:
            if col_name not in present:
                db.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_ddl}"))
                altered = True

    if "approval_requests" in existing_tables:
        approval_cols = {col["name"] for col in inspector.get_columns("approval_requests")}
        if "expires_at" not in approval_cols:
            db.execute(text("ALTER TABLE approval_requests ADD COLUMN expires_at TIMESTAMPTZ"))
            altered = True
        approval_indexes = {idx.get("name") for idx in inspector.get_indexes("approval_requests")}
        if "ix_approval_requests_status" not in approval_indexes:
            db.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_approval_requests_status "
                    "ON approval_requests (status)"
                )
            )
            altered = True

    if "audit_logs" in existing_tables:
        existing_indexes = {idx.get("name") for idx in inspector.get_indexes("audit_logs")}
        if "ix_audit_logs_actor_timestamp" not in existing_indexes:
            db.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_audit_logs_actor_timestamp "
                    "ON audit_logs (actor, timestamp)"
                )
            )
            altered = True
        if "ix_audit_logs_decision" not in existing_indexes:
            db.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_audit_logs_decision "
                    "ON audit_logs (decision)"
                )
            )
            altered = True

    if altered:
        db.commit()


def init_db(session_factory: sessionmaker[Session], *, seed_demo_orders: bool = False) -> None:
    """Create missing database tables, migrate new columns, and optionally seed demo data."""
    with session_factory() as db:
        Base.metadata.create_all(bind=db.get_bind())
        _ensure_missing_columns(db)
        if seed_demo_orders:
            seed_orders(db)
