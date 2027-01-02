"""Defines the SQLAlchemy ORM tables: SystemState, Order, User, Invoice, SupportTicket,
InternalSecret, EmailMessage, AuditLog, ApprovalRequest, ThreatMemory, and PinnedTool."""

import json
from datetime import datetime, timezone
from typing import Any

import numpy as np
from sqlalchemy import DateTime, Float, Index, Integer, LargeBinary, String, Text, TypeDecorator
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


EMBEDDING_DIM = 384


class EmbeddingVector(TypeDecorator[list[float]]):
    """Stores embeddings as compact little-endian float32 BYTEA (reads legacy JSON too)."""

    impl = LargeBinary
    cache_ok = True

    def __init__(self, dim: int = EMBEDDING_DIM) -> None:
        super().__init__()
        self.dim = dim

    def process_bind_param(self, value: Any, dialect: Any) -> bytes | None:
        if value is None:
            return None
        return np.asarray(value, dtype="<f4").tobytes()

    def process_result_value(self, value: Any, dialect: Any) -> list[float] | None:
        if value is None:
            return None
        if isinstance(value, str):
            return [float(x) for x in json.loads(value)]
        if isinstance(value, (bytes, bytearray, memoryview)):
            raw = bytes(value)
            if not raw:
                return []
            if raw.startswith(b"["):
                return [float(x) for x in json.loads(raw)]
            return np.frombuffer(raw, dtype="<f4").tolist()
        return [float(x) for x in value]


def utcnow() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Base class for all Banseki database tables."""


class SystemState(Base):
    """Persistent key-value operational flags (e.g., global kill_switch)."""

    __tablename__ = "system_state"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(256), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class Order(Base):
    """Demo orders table queried in Sandbox mode."""

    __tablename__ = "orders"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    customer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    item: Mapped[str] = mapped_column(String(160), nullable=False)
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class User(Base):
    """Seeded user directory table with customer names, emails, roles, and subscription plans."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(160), nullable=False)
    role: Mapped[str] = mapped_column(String(80), nullable=False)
    plan: Mapped[str] = mapped_column(String(40), nullable=False)
    country: Mapped[str] = mapped_column(String(60), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class Invoice(Base):
    """Demo billing invoices table queried in Sandbox mode."""

    __tablename__ = "invoices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    invoice_no: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    customer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(String(40), nullable=False)
    payment_method: Mapped[str] = mapped_column(String(60), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class SupportTicket(Base):
    """Demo customer support tickets table; includes a realistic DLP test card in notes."""

    __tablename__ = "support_tickets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    customer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(160), nullable=False)
    subject: Mapped[str] = mapped_column(String(200), nullable=False)
    priority: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class InternalSecret(Base):
    """Blocked internal vault metadata table used to demonstrate SQL AST table blocking."""

    __tablename__ = "internal_secrets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    service_name: Mapped[str] = mapped_column(String(120), nullable=False)
    environment: Mapped[str] = mapped_column(String(40), nullable=False)
    key_hint: Mapped[str] = mapped_column(String(80), nullable=False)
    owner: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class EmailMessage(Base):
    """Outbox table storing AI-drafted emails actually delivered after firewall/HITL approval."""

    __tablename__ = "emails"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    recipient: Mapped[str] = mapped_column(String(160), nullable=False)
    subject: Mapped[str] = mapped_column(String(240), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="SENT", nullable=False)
    actor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    approval_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class AuditLog(Base):
    """Tamper-evident SHA-256 hash-chained log recording every gateway decision."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_actor_timestamp", "actor", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    protocol: Mapped[str] = mapped_column(String(20), default="http", nullable=False)
    tool_name: Mapped[str] = mapped_column(String(120), default="sql_query", nullable=False)
    actor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    user_prompt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    generated_sql: Mapped[str] = mapped_column(Text, default="", nullable=False)
    request_payload: Mapped[str] = mapped_column(Text, default="", nullable=False)
    decision: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    rule_triggered: Mapped[str] = mapped_column(String(120), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    detection_layer: Mapped[str] = mapped_column(String(40), default="deterministic", nullable=False)
    risk_breakdown: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    curr_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class ApprovalRequest(Base):
    """Human-in-the-Loop (HITL) approval queue entry for paused tool calls."""

    __tablename__ = "approval_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    status: Mapped[str] = mapped_column(String(20), default="PENDING", nullable=False, index=True)
    protocol: Mapped[str] = mapped_column(String(20), default="http", nullable=False)
    tool_name: Mapped[str] = mapped_column(String(120), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    user_prompt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    generated_sql: Mapped[str] = mapped_column(Text, default="", nullable=False)
    request_payload: Mapped[str] = mapped_column(Text, default="", nullable=False)
    request_fingerprint: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    rule_triggered: Mapped[str] = mapped_column(String(120), nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_breakdown: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    reviewer_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    audit_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ThreatMemory(Base):
    """Adaptive threat memory storing L2-normalized embeddings of blocked/denied prompts."""

    __tablename__ = "threat_memory"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    prompt_text: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_text: Mapped[str] = mapped_column(Text, nullable=False)
    embedding: Mapped[list[float]] = mapped_column(EmbeddingVector(EMBEDDING_DIM), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_triggered: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    actor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    label: Mapped[str] = mapped_column(String(16), default="threat", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_matched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PinnedTool(Base):
    """Canonical SHA-256 manifest pins for MCP tools (tool poisoning / rug-pull defense)."""

    __tablename__ = "pinned_tools"
    __table_args__ = (
        Index("ix_pinned_tools_server_name", "server_id", "tool_name", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[str] = mapped_column(String(120), default="builtin", nullable=False)
    tool_name: Mapped[str] = mapped_column(String(120), nullable=False)
    schema_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="APPROVED", nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )
