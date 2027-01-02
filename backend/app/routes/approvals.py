"""Human-in-the-Loop (HITL) approval routes."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.db import get_db
from app.firewall.ai import embed_text_local, remember_threat
from app.firewall.detectors import normalize_for_security
from app.firewall.ledger import append_audit_log, is_approval_expired
from app.firewall.pipeline import (
    ToolCallInput,
    evaluate_request,
)
from app.models import ApprovalRequest
from app.sandbox import (
    execute_send_email,
    execute_sql_with_dlp,
)
from app.schemas import ApprovalDecisionRequest, ApprovalEntry, ExecuteApprovalResponse

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["approvals"])
_VALID_STATUSES = frozenset({"PENDING", "APPROVED", "DENIED", "CONSUMED"})


# ═══════════════════════════════════════════════════════════════════════════
# HITL Queue & Decision Routes
# ═══════════════════════════════════════════════════════════════════════════

def _record_hitl_feedback(db: Session, request: Request, row: ApprovalRequest, *, label: int) -> None:
    """Best-effort update to bidirectional ThreatMemory on HITL decision."""
    prompt = (row.user_prompt or "").strip()
    if not prompt:
        return
    policy = getattr(request.app.state, "policy", None)
    ai_cfg = getattr(policy, "ai_firewall", None)
    if ai_cfg is None or not ai_cfg.enabled or not ai_cfg.threat_memory_enabled:
        return

    norm_prompt = normalize_for_security(prompt).normalized.strip() or prompt
    emb = None
    try:
        emb = embed_text_local(norm_prompt)
    except Exception as exc:  # pragma: no cover - best-effort
        logger.warning("Embedding unavailable for HITL feedback on approval #%s: %s", row.id, exc)

    if label == 1:
        try:
            remember_threat(
                db, prompt, embedding=emb, source="hitl_denied",
                rule_triggered="HITL_DENIED", actor=row.actor, label="threat",
            )
        except Exception as exc:  # pragma: no cover - best-effort
            logger.warning("Threat memory learn on HITL deny failed for approval #%s: %s", row.id, exc)
            db.rollback()
    elif row.rule_triggered == "AI_RISK_REQUIRE_APPROVAL":
        try:
            remember_threat(
                db, prompt, embedding=emb, source="hitl_approved",
                rule_triggered="HITL_APPROVED", actor=row.actor, label="benign",
            )
        except Exception as exc:  # pragma: no cover - best-effort
            logger.warning("Benign memory learn on HITL approve failed for approval #%s: %s", row.id, exc)
            db.rollback()


def _decide(
    approval_id: int,
    *,
    status: str,
    decision: str,
    rule: str,
    payload: ApprovalDecisionRequest | None,
    db: Session,
) -> ApprovalRequest:
    row = db.get(ApprovalRequest, approval_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Approval request #{approval_id} not found")
    if row.status != "PENDING":
        raise HTTPException(status_code=409, detail=f"Approval #{approval_id} is already {row.status}")
    if is_approval_expired(row):
        raise HTTPException(status_code=409, detail=f"Approval #{approval_id} has expired")

    note = (payload.note.strip() or None) if payload and payload.note else None
    upd = db.execute(
        update(ApprovalRequest)
        .where(ApprovalRequest.id == approval_id, ApprovalRequest.status == "PENDING")
        .values(status=status, reviewer_note=note, decided_at=datetime.now(timezone.utc))
    )
    if upd.rowcount != 1:
        db.rollback()
        current = db.get(ApprovalRequest, approval_id)
        if current is None:
            raise HTTPException(status_code=404, detail=f"Approval request #{approval_id} not found")
        raise HTTPException(status_code=409, detail=f"Approval #{approval_id} is already {current.status}")
    db.commit()
    db.refresh(row)

    append_audit_log(
        db,
        user_prompt=row.user_prompt,
        generated_sql=row.generated_sql,
        decision=decision,
        rule_triggered=rule,
        protocol=row.protocol,
        tool_name=row.tool_name,
        actor=row.actor,
        request_payload=row.request_payload,
        risk_score=row.risk_score,
        detection_layer="hitl_review",
        risk_breakdown=row.risk_breakdown or "{}",
    )
    db.refresh(row)
    return row


@router.get("/approvals", response_model=list[ApprovalEntry], dependencies=[Depends(require_api_key)])
def list_approvals(status: str | None = Query(default=None), db: Session = Depends(get_db)) -> list[ApprovalRequest]:
    """List HITL approval requests newest-first, optionally filtered by status."""
    stmt = select(ApprovalRequest)
    if status is not None:
        norm = status.strip().upper()
        if norm not in _VALID_STATUSES:
            raise HTTPException(status_code=422, detail=f"Invalid status '{status}'")
        stmt = stmt.where(ApprovalRequest.status == norm)
    return list(db.scalars(stmt.order_by(ApprovalRequest.id.desc())).all())


@router.post("/approvals/{approval_id}/approve", response_model=ApprovalEntry, dependencies=[Depends(require_api_key)])
def approve_request(
    approval_id: int,
    request: Request,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
) -> ApprovalRequest:
    """Approve a PENDING request so it can replay once."""
    row = _decide(approval_id, status="APPROVED", decision="APPROVED", rule="HITL_APPROVED", payload=payload, db=db)
    _record_hitl_feedback(db, request, row, label=0)
    db.refresh(row)
    return row


@router.post("/approvals/{approval_id}/deny", response_model=ApprovalEntry, dependencies=[Depends(require_api_key)])
def deny_request(
    approval_id: int,
    request: Request,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
) -> ApprovalRequest:
    """Deny a PENDING request, log the rejection, and learn it into Threat Memory."""
    row = _decide(approval_id, status="DENIED", decision="BLOCKED", rule="HITL_DENIED", payload=payload, db=db)
    _record_hitl_feedback(db, request, row, label=1)
    db.refresh(row)
    return row


@router.post("/approvals/{approval_id}/execute", response_model=ExecuteApprovalResponse, dependencies=[Depends(require_api_key)])
def execute_approval(
    approval_id: int,
    request: Request,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
) -> ExecuteApprovalResponse:
    """Approve (if PENDING), consume the single-use HITL grant, and execute SQL/email."""
    row = db.get(ApprovalRequest, approval_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Approval #{approval_id} not found")
    if row.status in {"DENIED", "CONSUMED"}:
        raise HTTPException(status_code=409, detail=f"Approval #{approval_id} is already {row.status}")
    if is_approval_expired(row):
        raise HTTPException(status_code=409, detail=f"Approval #{approval_id} has expired")

    if row.status == "PENDING":
        note = (payload.note.strip() or None) if payload and payload.note else None
        upd = db.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == approval_id, ApprovalRequest.status == "PENDING")
            .values(
                status="APPROVED",
                reviewer_note=note or row.reviewer_note or "Approved & executed via console",
                decided_at=datetime.now(timezone.utc),
            )
        )
        if upd.rowcount != 1:
            db.rollback()
            current = db.get(ApprovalRequest, approval_id)
            if current is None:
                raise HTTPException(status_code=404, detail=f"Approval #{approval_id} not found")
            raise HTTPException(status_code=409, detail=f"Approval #{approval_id} is already {current.status}")
        db.commit()
        db.refresh(row)
        append_audit_log(
            db, user_prompt=row.user_prompt, generated_sql=row.generated_sql, decision="APPROVED",
            rule_triggered="HITL_APPROVED", protocol=row.protocol, tool_name=row.tool_name,
            actor=row.actor, request_payload=row.request_payload,
            risk_score=row.risk_score, detection_layer="hitl_review", risk_breakdown=row.risk_breakdown or "{}",
        )
        _record_hitl_feedback(db, request, row, label=0)

    policy = request.app.state.policy
    args = json.loads(row.request_payload or "{}") if row.request_payload else ({"sql": row.generated_sql} if row.generated_sql else {})
    exec_call = ToolCallInput(row.tool_name, args, row.protocol, row.user_prompt, row.actor, approval_id=row.id)
    verdict = evaluate_request(db, policy, exec_call)
    if verdict.decision != "ALLOWED":
        db.refresh(row)
        return ExecuteApprovalResponse(
            approval=row, decision=verdict.decision, rule_triggered=verdict.rule_triggered,
            audit_id=verdict.audit_id, message=verdict.reason,
        )

    affected, rows_payload, sent_payload, msg = 0, [], None, "Executed approved action"
    final_verdict = verdict
    if row.tool_name == "send_email":
        sent_payload, msg = execute_send_email(db, args, actor=row.actor, approval_id=row.id)
    elif row.generated_sql.strip():
        exec_res = execute_sql_with_dlp(db, policy, exec_call, verdict, row.generated_sql, record_allow_audit=False)
        if exec_res.error_message is not None:
            raise HTTPException(status_code=400, detail=f"SQL execution failed: {exec_res.error_message}")
        if not exec_res.ok:
            db.refresh(row)
            return ExecuteApprovalResponse(
                approval=row, decision=exec_res.verdict.decision,
                rule_triggered=exec_res.verdict.rule_triggered, audit_id=exec_res.verdict.audit_id,
                rows=[], message=exec_res.verdict.reason,
            )
        final_verdict = exec_res.verdict
        rows_payload = exec_res.rows
        affected = exec_res.affected_rows
        msg = f"SQL executed ({affected} row(s) {'returned' if exec_res.returns_rows else 'affected'})"

    db.refresh(row)
    return ExecuteApprovalResponse(
        approval=row, decision=final_verdict.decision, rule_triggered=final_verdict.rule_triggered,
        audit_id=final_verdict.audit_id, affected_rows=affected, rows=rows_payload,
        sent_email=sent_payload, message=msg,
    )
