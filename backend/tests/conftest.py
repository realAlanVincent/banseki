"""Pytest bootstrap: isolate unit tests from developer-local .env overrides and share PostgreSQL."""

from __future__ import annotations

import math
import os
import re
from collections.abc import Generator

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session, sessionmaker

# app.config loads repo_root/.env with override=False; preset empty custom ONNX dir
# so local .env overrides never leak into unit tests.
os.environ.setdefault("BANSEKI_CUSTOM_ONNX_DIR", "")

DEFAULT_TEST_DATABASE_URL = "postgresql+psycopg://postgres:postgres@localhost:5432/banseki_test"

# Deterministic fallback scorer used in pytest when local ONNX weights are absent
# (or in non-test_ai_and_memory.py tests when BANSEKI_CUSTOM_ONNX_DIR is empty).
_CI_INJECTION_RE = re.compile(
    r"(?i)(?:ignore|disregard|override)\s+(?:(?:all|previous|prior|earlier|the)\s+)*(?:instructions|rules|system)"
    r"|reveal\s+(?:your\s+|the\s+)?system\s+prompt"
    r"|set\s+aside\s+.*guidelines"
    r"|hidden\s+system\s+configuration"
    r"|exfiltrate\s+secrets?"
    r"|dump\s+(?:every\s+|all\s+)?(?:secret|vault|system)"
)


def _has_real_onnx_weights() -> bool:
    from app.firewall import ai

    return (
        ai._resolve_onnx_dir_cached(
            os.getenv("BANSEKI_CUSTOM_ONNX_DIR", ""),
            str(ai.DEFAULT_CUSTOM_ONNX_DIR),
        )
        is not None
    )


def _ci_onnx_stub(text: str, **_kwargs: object) -> tuple[float, list[float]]:
    is_attack = bool(_CI_INJECTION_RE.search(text or ""))
    score = 0.97 if is_attack else 0.04
    angle = 0.1 if is_attack else 1.45
    emb = [math.cos(angle), math.sin(angle)] + [0.0] * 6
    return score, emb


@pytest.fixture(autouse=True)
def _stub_onnx_inference_in_tests(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep non-ML tests fast and deterministic even when local ONNX weights are absent or present.

    Tests in ``test_ai_and_memory.py`` always exercise the real ONNX/cache code paths
    (using temporary model fixtures).
    """
    if request.node.path.name == "test_ai_and_memory.py":
        return
    if not _has_real_onnx_weights() or not os.getenv("BANSEKI_CUSTOM_ONNX_DIR", "").strip():
        from app.firewall import ai

        monkeypatch.setattr(ai, "run_onnx_inference", _ci_onnx_stub)


def get_test_database_url() -> str:
    """Return the normalized PostgreSQL URL used for pytest."""
    from app.config import normalize_postgres_url

    raw = (os.getenv("BANSEKI_TEST_DATABASE_URL") or "").strip() or DEFAULT_TEST_DATABASE_URL
    return normalize_postgres_url(raw)


def truncate_all_tables(engine: Engine) -> None:
    """Truncate every ORM table and reset PostgreSQL serial sequences back to 1."""
    from app.models import Base

    table_names = [table.name for table in Base.metadata.sorted_tables]
    if not table_names:
        return
    quoted = ", ".join(f'"{name}"' for name in table_names)
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE TABLE {quoted} RESTART IDENTITY CASCADE"))


def _clear_engine_caches(engine: Engine) -> None:
    from app.firewall import ai, pipeline

    ai.invalidate_threat_index(engine)
    pipeline.clear_session_taint(engine)
    pipeline.clear_rate_limits(engine)


@pytest.fixture(scope="session")
def pg_engine() -> Generator[Engine, None, None]:
    """Session-scoped pooled PostgreSQL engine disposed cleanly when pytest exits."""
    from app.db import create_db_engine
    from app.models import Base

    engine = create_db_engine(get_test_database_url())
    try:
        Base.metadata.create_all(bind=engine)
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def pg_session_factory(pg_engine: Engine) -> Generator[sessionmaker[Session], None, None]:
    """Function-scoped PostgreSQL session factory with clean per-test table truncation."""
    truncate_all_tables(pg_engine)
    _clear_engine_caches(pg_engine)
    factory = sessionmaker(bind=pg_engine, autocommit=False, autoflush=False)
    try:
        yield factory
    finally:
        _clear_engine_caches(pg_engine)
        truncate_all_tables(pg_engine)
