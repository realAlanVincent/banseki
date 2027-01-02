"""Tamper-evident ledger & single-use Human-in-the-Loop (HITL) approval store.

Two clean sections backed by PostgreSQL:
    1. Audit Hash Chain  — advisory-locked GENESIS-rooted SHA-256 chain appender + O(1)-memory verifier.
    2. HITL Approvals    — canonical SHA-256 request fingerprinting, creation, expiry, and atomic consume.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import or_, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import ApprovalRequest, AuditLog


# ═══════════════════════════════════════════════════════════════════════════
# 1. Tamper-Evident SHA-256 Audit Log Chain
# ═══════════════════════════════════════════════════════════════════════════

GENESIS_HASH = "GENESIS"
AUDIT_CHAIN_ADVISORY_LOCK_ID = 728194


@dataclass(frozen=True)
class ChainVerification:
    """Result of scanning all audit_logs rows from GENESIS."""

    valid: bool
    broken_id: int | None
    total_logs: int
    tampered_ids: list[int] = field(default_factory=list)


def _utc_iso(ts: datetime) -> str:
    utc_dt = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
    return utc_dt.isoformat()


def compute_row_hash(
    *,
    prev_hash: str,
    timestamp: datetime,
    protocol: str,
    tool_name: str,
    actor: str | None,
    user_prompt: str,
    generated_sql: str,
    request_payload: str,
    decision: str,
    rule_triggered: str,
    latency_ms: float,
    risk_score: int = 0,
    detection_layer: str = "deterministic",
    risk_breakdown: str = "{}",
) -> str:
    """Compute SHA-256(prev_hash + canonical JSON row fields)."""
    payload = {
        "prev_hash": prev_hash,
        "timestamp": _utc_iso(timestamp),
        "protocol": protocol,
        "tool_name": tool_name,
        "actor": actor,
        "user_prompt": user_prompt,
        "generated_sql": generated_sql,
        "request_payload": request_payload,
        "decision": decision,
        "rule_triggered": rule_triggered,
        "risk_score": int(risk_score),
        "detection_layer": detection_layer,
        "risk_breakdown": str(risk_breakdown if risk_breakdown is not None else "{}"),
        "latency_ms": round(float(latency_ms), 4),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def append_audit_log(
    db: Session,
    *,
    user_prompt: str,
    generated_sql: str,
    decision: str,
    rule_triggered: str,
    protocol: str = "http",
    tool_name: str = "sql_query",
    actor: str | None = None,
    request_payload: str = "",
    latency_ms: float = 0.0,
    risk_score: int = 0,
    detection_layer: str = "deterministic",
    risk_breakdown: str = "{}",
) -> AuditLog:
    """Append one hash-chained AuditLog row safely across concurrent requests and workers."""
    rounded_ms = round(float(latency_ms), 4)
    normalized_risk = int(risk_score)
    for attempt in range(5):
        db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": AUDIT_CHAIN_ADVISORY_LOCK_ID},
        )
        prev_hash = (
            db.scalar(select(AuditLog.curr_hash).order_by(AuditLog.id.desc()).limit(1))
            or GENESIS_HASH
        )
        ts = datetime.now(timezone.utc)
        curr_hash = compute_row_hash(
            prev_hash=prev_hash, timestamp=ts, protocol=protocol, tool_name=tool_name,
            actor=actor, user_prompt=user_prompt, generated_sql=generated_sql,
            request_payload=request_payload, decision=decision,
            rule_triggered=rule_triggered, latency_ms=rounded_ms,
            risk_score=normalized_risk, detection_layer=detection_layer,
            risk_breakdown=risk_breakdown,
        )
        entry = AuditLog(
            timestamp=ts, protocol=protocol, tool_name=tool_name, actor=actor,
            user_prompt=user_prompt, generated_sql=generated_sql,
            request_payload=request_payload, decision=decision,
            rule_triggered=rule_triggered, risk_score=normalized_risk,
            detection_layer=detection_layer, risk_breakdown=risk_breakdown,
            latency_ms=rounded_ms, prev_hash=prev_hash, curr_hash=curr_hash,
        )
        db.add(entry)
        try:
            db.commit()
            db.refresh(entry)
            return entry
        except IntegrityError:
            db.rollback()
            if attempt == 4:
                raise

    raise RuntimeError("Failed to append audit log after retries")


def verify_chain(db: Session) -> ChainVerification:
    """Stream every audit_logs row from GENESIS in O(1) memory and report tampered IDs."""
    rows = db.scalars(
        select(AuditLog).order_by(AuditLog.id.asc()).execution_options(yield_per=500)
    )
    expected_prev = GENESIS_HASH
    tampered_ids: list[int] = []
    total_logs = 0

    for row in rows:
        total_logs += 1
        expected_curr = compute_row_hash(
            prev_hash=row.prev_hash, timestamp=row.timestamp, protocol=row.protocol,
            tool_name=row.tool_name, actor=row.actor, user_prompt=row.user_prompt,
            generated_sql=row.generated_sql, request_payload=row.request_payload,
            decision=row.decision, rule_triggered=row.rule_triggered, latency_ms=row.latency_ms,
            risk_score=row.risk_score, detection_layer=row.detection_layer,
            risk_breakdown=row.risk_breakdown,
        )
        if row.prev_hash != expected_prev or row.curr_hash != expected_curr:
            tampered_ids.append(row.id)
        expected_prev = row.curr_hash

    return ChainVerification(
        valid=len(tampered_ids) == 0,
        broken_id=tampered_ids[0] if tampered_ids else None,
        total_logs=total_logs,
        tampered_ids=tampered_ids,
    )


# ═══════════════════════════════════════════════════════════════════════════
# 2. Single-Use SHA-256 Fingerprinted HITL Approvals
# ═══════════════════════════════════════════════════════════════════════════

def _as_utc(ts: datetime) -> datetime:
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)


def is_approval_expired(approval: ApprovalRequest, *, now: datetime | None = None) -> bool:
    """Return True when an approval has an expires_at timestamp in the past."""
    if approval.expires_at is None:
        return False
    ref = _as_utc(now) if now is not None else datetime.now(timezone.utc)
    return _as_utc(approval.expires_at) <= ref


def extract_sql(arguments: dict[str, Any] | None) -> str:
    """Extract a SQL string from common tool-call argument keys."""
    if not arguments:
        return ""
    for key in ("sql", "query", "statement"):
        value = arguments.get(key)
        if isinstance(value, str):
            return value
    return ""


def compute_fingerprint(tool_name: str, arguments: dict[str, Any] | None) -> str:
    """Compute a deterministic SHA-256 fingerprint over {tool_name, arguments}."""
    canonical = json.dumps(
        {"tool_name": (tool_name or "").strip(), "arguments": arguments or {}},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_pending_approval(
    db: Session,
    *,
    protocol: str,
    tool_name: str,
    actor: str | None,
    input_text: str | None,
    arguments: dict[str, Any],
    rule_triggered: str,
    reason: str,
    risk_score: int = 0,
    risk_breakdown: str = "{}",
    ttl_seconds: int | None = 900,
) -> ApprovalRequest:
    """Persist a PENDING approval row bound to the canonical SHA-256 request fingerprint."""
    expires_at = (
        datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        if ttl_seconds is not None
        else None
    )
    approval = ApprovalRequest(
        status="PENDING",
        protocol=protocol,
        tool_name=tool_name,
        actor=actor,
        user_prompt=input_text or "",
        generated_sql=extract_sql(arguments),
        request_payload=json.dumps(arguments, sort_keys=True, default=str),
        request_fingerprint=compute_fingerprint(tool_name, arguments),
        rule_triggered=rule_triggered,
        reason=reason or f"Paused pending human approval ({rule_triggered})",
        risk_score=int(risk_score),
        risk_breakdown=risk_breakdown,
        expires_at=expires_at,
    )
    db.add(approval)
    db.commit()
    db.refresh(approval)
    return approval


def consume_approved_request(
    db: Session,
    *,
    approval_id: int,
    tool_name: str,
    arguments: dict[str, Any],
) -> tuple[bool, str]:
    """Atomically transition an unexpired APPROVED request to CONSUMED if its fingerprint matches."""
    expected_fp = compute_fingerprint(tool_name, arguments)
    now = datetime.now(timezone.utc)

    result = db.execute(
        update(ApprovalRequest)
        .where(
            ApprovalRequest.id == approval_id,
            ApprovalRequest.status == "APPROVED",
            ApprovalRequest.request_fingerprint == expected_fp,
            or_(ApprovalRequest.expires_at.is_(None), ApprovalRequest.expires_at > now),
        )
        .values(status="CONSUMED", consumed_at=now)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    db.expire_all()

    if result.rowcount == 1:
        return True, f"Consumed single-use HITL approval #{approval_id}"

    existing = db.get(ApprovalRequest, approval_id)
    if existing is None:
        return False, f"Approval request #{approval_id} not found"
    if existing.status != "APPROVED":
        return False, f"Approval #{approval_id} is {existing.status} (expected APPROVED)"
    if is_approval_expired(existing, now=now):
        return False, f"Approval #{approval_id} has expired"
    if not hmac.compare_digest(existing.request_fingerprint or "", expected_fp):
        return False, f"Request fingerprint mismatch for approval #{approval_id}"
    return False, f"Approval #{approval_id} could not be consumed"
