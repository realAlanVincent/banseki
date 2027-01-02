"""Banseki FastAPI Application Factory (single entry point of the backend).

4 clean steps:
    1. Load security policy from banseki.yaml and connect PostgreSQL via DATABASE_URL.
    2. Pre-warm the local CPU INT8 ONNX model when BANSEKI_WARMUP=1.
    3. Enable GZip compression and CORS for the React/Vite console.
    4. Register the 4 consolidated routers: api, approvals, mcp, and agent.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from sqlalchemy.orm import Session, sessionmaker

from app.config import PolicyConfig, get_settings, load_policy
from app.db import init_db, make_session_factory
from app.http_client import close_http_clients
from app.routes import agent, api, approvals, mcp

logger = logging.getLogger(__name__)


def _should_warmup_models() -> bool:
    """Return True when startup ONNX warmup is enabled (always skipped during pytest)."""
    if "PYTEST_CURRENT_TEST" in os.environ:
        return False
    return os.getenv("BANSEKI_WARMUP", "").strip().lower() in {"1", "true", "yes", "on"}


def _warmup_models() -> None:
    """Run one dummy ONNX pass on startup to avoid cold-start lag."""
    try:
        from app.firewall.ai import warmup_onnx_session

        warmup_onnx_session()
    except Exception as exc:
        logger.warning("Startup model warmup skipped: %s", exc)


def create_app(
    policy: PolicyConfig | None = None,
    session_factory: sessionmaker[Session] | None = None,
    *,
    api_key: str | None = None,
    cors_origins: Sequence[str] | None = None,
) -> FastAPI:
    """Create and configure the FastAPI gateway app (used by uvicorn and pytest)."""
    active_policy = policy if policy is not None else load_policy()
    if session_factory is not None:
        active_sf = session_factory
    else:
        db_url = active_policy.sandbox.database_url or get_settings().database_url
        active_sf = make_session_factory(db_url)

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI):
        init_db(fastapi_app.state.session_factory, seed_demo_orders=True)
        if _should_warmup_models():
            await run_in_threadpool(_warmup_models)
        try:
            yield
        finally:
            close_http_clients()

    fastapi_app = FastAPI(title="banseki", lifespan=lifespan)
    fastapi_app.state.policy = active_policy
    fastapi_app.state.session_factory = active_sf
    fastapi_app.state.api_key = api_key

    origins = (
        list(cors_origins)
        if cors_origins is not None
        else list(get_settings().cors_origins)
    )
    fastapi_app.add_middleware(GZipMiddleware, minimum_size=1024)
    fastapi_app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @fastapi_app.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    for router in (api.router, approvals.router, mcp.router, agent.router):
        fastapi_app.include_router(router)

    return fastapi_app


app = create_app()
