"""Core REST API router: health, evaluation, control, dashboard, audit, and sandbox reset.

Endpoints:
    GET  /healthz, /readyz
    POST /v1/evaluate, /v1/scan-output
    GET  /api/status, /api/stats, /api/dashboard, /api/logs, /api/audit/verify
    POST /api/kill-switch, /api/sandbox/reset
"""

from __future__ import annotations

from fnmatch import fnmatchcase

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import case, delete, func, or_, select, text
from sqlalchemy.orm import Session

from app.auth import configured_api_key, require_api_key
from app.config import PolicyConfig, SqlFirewallConfig
from app.db import get_db, reset_table_sequences, seed_orders
from app.firewall.ai import (
    get_active_ml_metadata,
    get_active_provider_label,
    invalidate_threat_index,
    resolve_onnx_intra_op_threads,
)
from app.firewall.ledger import AUDIT_CHAIN_ADVISORY_LOCK_ID, verify_chain
from app.firewall.pipeline import (
    GuardVerdict,
    ToolCallInput,
    clear_rate_limits,
    clear_session_taint,
    evaluate_request,
    is_killed,
    scan_outbound_output,
    set_killed,
)
from app.models import (
    ApprovalRequest,
    AuditLog,
    EmailMessage,
    InternalSecret,
    Invoice,
    Order,
    PinnedTool,
    SupportTicket,
    ThreatMemory,
    User,
)
from app.routes.approvals import list_approvals
from app.schemas import (
    AuditLogEntry,
    AuditVerifyResponse,
    DashboardResponse,
    EvaluateRequest,
    GuardVerdictResponse,
    HealthzResponse,
    KillSwitchRequest,
    OwaspControlEntry,
    PolicySummaryResponse,
    ReadyzResponse,
    SandboxResetResponse,
    SandboxTableInfo,
    SandboxTableRowsResponse,
    ScanFindingResponse,
    ScanOutputRequest,
    SimulateTamperResponse,
    StatsResponse,
    StatusResponse,
    ThreatMemoryItem,
)

router = APIRouter(tags=["api"])


def _to_verdict_response(verdict: GuardVerdict) -> GuardVerdictResponse:
    return GuardVerdictResponse(
        decision=verdict.decision,
        rule_triggered=verdict.rule_triggered,
        reason=verdict.reason,
        sanitized_arguments=verdict.sanitized_arguments,
        findings=[
            ScanFindingResponse(
                scanner=f.scanner, rule_id=f.rule_id, severity=f.severity,
                message=f.message, field=f.field,
            )
            for f in verdict.findings
        ],
        audit_id=verdict.audit_id,
        curr_hash=verdict.curr_hash,
        approval_id=verdict.approval_id,
        latency_ms=verdict.latency_ms,
        risk_score=verdict.risk_score,
        detection_layer=verdict.detection_layer,
        risk_breakdown=verdict.risk_breakdown,
    )


def _build_status(request: Request, db: Session, *, killed: bool) -> StatusResponse:
    ml_meta = get_active_ml_metadata()
    return StatusResponse(
        status="ok",
        killed=killed,
        auth_required=bool(configured_api_key(request)),
        database_backend=db.get_bind().dialect.name,
        ml_model=str(ml_meta["model_label"]),
        ml_device=get_active_provider_label(),
    )


# ── Health Probes ──────────────────────────────────────────────────────────

@router.get("/healthz", response_model=HealthzResponse)
def healthz() -> HealthzResponse:
    """Fast liveness check without touching the database."""
    return HealthzResponse(status="ok", service="banseki")


@router.get("/readyz", responses={200: {"model": ReadyzResponse}, 503: {"model": ReadyzResponse}})
def readyz(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    """Verify policy is loaded and the database answers SELECT 1."""
    policy = getattr(request.app.state, "policy", None)
    if not isinstance(policy, PolicyConfig):
        body = ReadyzResponse(status="not_ready", database="unknown", detail="Policy not loaded")
        return JSONResponse(status_code=503, content=body.model_dump(exclude_none=True))
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        body = ReadyzResponse(
            status="not_ready", database="unavailable", policy_version=policy.version,
            detail=f"Database check failed: {exc}",
        )
        return JSONResponse(status_code=503, content=body.model_dump(exclude_none=True))
    body = ReadyzResponse(status="ready", database="ok", policy_version=policy.version)
    return JSONResponse(status_code=200, content=body.model_dump(exclude_none=True))


# ── Firewall Evaluation API (/v1) ──────────────────────────────────────────

@router.post("/v1/evaluate", response_model=GuardVerdictResponse, dependencies=[Depends(require_api_key)])
def evaluate_tool_call(
    payload: EvaluateRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> GuardVerdictResponse:
    """Evaluate a tool call through the 5-gate security firewall pipeline."""
    call = ToolCallInput(
        tool_name=payload.tool_name,
        arguments=payload.arguments,
        protocol=payload.protocol,
        input_text=payload.input_text,
        actor=payload.actor,
        session_id=payload.session_id,
        approval_id=payload.approval_id,
    )
    return _to_verdict_response(evaluate_request(db, request.app.state.policy, call))


@router.post("/v1/scan-output", response_model=GuardVerdictResponse, dependencies=[Depends(require_api_key)])
def scan_output(
    payload: ScanOutputRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> GuardVerdictResponse:
    """Scan outbound tool output text for leaked secrets, PII, or indirect prompt injection."""
    call = ToolCallInput(
        tool_name=payload.tool_name,
        arguments={},
        protocol=payload.protocol,
        actor=payload.actor,
    )
    return _to_verdict_response(scan_outbound_output(db, request.app.state.policy, payload.output_text, req=call))


# ── Control, Telemetry & Dashboard (/api) ──────────────────────────────────

@router.get("/api/status", response_model=StatusResponse)
def get_status(request: Request, db: Session = Depends(get_db)) -> StatusResponse:
    """Return gateway status, kill switch flag, DB dialect, and local ML runtime info."""
    return _build_status(request, db, killed=is_killed(db))


@router.post("/api/kill-switch", response_model=StatusResponse, dependencies=[Depends(require_api_key)])
def toggle_kill_switch(
    payload: KillSwitchRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> StatusResponse:
    """Enable or disable the persistent global kill switch."""
    killed = set_killed(db, payload.killed)
    return _build_status(request, db, killed=killed)


@router.get("/api/stats", response_model=StatsResponse, dependencies=[Depends(require_api_key)])
def get_stats(db: Session = Depends(get_db)) -> StatsResponse:
    """Return aggregate counts across audit_logs and pending approvals in one SQL query."""
    pending_subq = (
        select(func.count(ApprovalRequest.id))
        .where(ApprovalRequest.status == "PENDING")
        .scalar_subquery()
        .label("pending")
    )
    row = db.execute(
        select(
            func.count(AuditLog.id).label("total"),
            func.coalesce(func.sum(case((AuditLog.decision == "ALLOWED", 1), else_=0)), 0).label("allowed"),
            func.coalesce(func.sum(case((AuditLog.decision == "BLOCKED", 1), else_=0)), 0).label("blocked"),
            func.coalesce(func.sum(case((AuditLog.decision == "APPROVED", 1), else_=0)), 0).label("approved"),
            func.coalesce(func.sum(case((AuditLog.decision == "REQUIRE_APPROVAL", 1), else_=0)), 0).label("require_approval"),
            func.coalesce(func.avg(AuditLog.latency_ms), 0.0).label("avg_latency"),
            func.coalesce(func.avg(AuditLog.risk_score), 0.0).label("avg_risk"),
            pending_subq,
        )
    ).one()

    total = int(row.total or 0)
    blocked = int(row.blocked or 0)
    return StatsResponse(
        total_logs=total,
        allowed=int(row.allowed or 0),
        blocked=blocked,
        approved=int(row.approved or 0),
        require_approval=int(row.require_approval or 0),
        pending_approvals=int(row.pending or 0),
        block_rate=round((blocked / total) * 100.0, 2) if total else 0.0,
        avg_latency_ms=round(float(row.avg_latency or 0.0), 4),
        avg_risk_score=round(float(row.avg_risk or 0.0), 2),
    )


def _build_logs_query(
    decision: str | None,
    protocol: str | None,
    q: str | None,
):
    stmt = select(AuditLog)
    if decision and decision.strip():
        stmt = stmt.where(AuditLog.decision == decision.strip().upper())
    if protocol and protocol.strip():
        stmt = stmt.where(AuditLog.protocol == protocol.strip().lower())
    if q and q.strip():
        escaped = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        stmt = stmt.where(
            or_(
                AuditLog.user_prompt.ilike(pattern, escape="\\"),
                AuditLog.generated_sql.ilike(pattern, escape="\\"),
                AuditLog.rule_triggered.ilike(pattern, escape="\\"),
                AuditLog.tool_name.ilike(pattern, escape="\\"),
            )
        )
    return stmt


@router.get("/api/logs", response_model=list[AuditLogEntry], dependencies=[Depends(require_api_key)])
def list_logs(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    decision: str | None = Query(default=None),
    protocol: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[AuditLog]:
    """Return audit logs ordered newest-first with optional search and filters."""
    stmt = _build_logs_query(decision, protocol, q)
    return list(db.scalars(stmt.order_by(AuditLog.id.desc()).offset(offset).limit(limit)).all())


@router.get("/api/audit/verify", response_model=AuditVerifyResponse, dependencies=[Depends(require_api_key)])
def verify_audit_chain(db: Session = Depends(get_db)) -> AuditVerifyResponse:
    """Verify every SHA-256 link in audit_logs starting from GENESIS."""
    result = verify_chain(db)
    return AuditVerifyResponse(
        valid=result.valid,
        broken_id=result.broken_id,
        tampered_ids=result.tampered_ids,
        total_logs=result.total_logs,
    )


@router.get("/api/dashboard", response_model=DashboardResponse, dependencies=[Depends(require_api_key)])
def get_dashboard(
    request: Request,
    decision: str | None = Query(default=None),
    q: str | None = Query(default=None),
    approval_status: str | None = Query(default="PENDING"),
    include_chain: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> DashboardResponse:
    """Return status, stats, logs, approvals, and optional chain verification in one call."""
    app_filter = None if not approval_status or approval_status.upper() == "ALL" else approval_status
    return DashboardResponse(
        status=get_status(request, db),
        stats=get_stats(db),
        logs=list_logs(limit=100, offset=0, decision=decision, protocol=None, q=q, db=db),
        approvals=list_approvals(status=app_filter, db=db),
        chain=verify_audit_chain(db) if include_chain else None,
    )


# ── Sandbox Viewer, Memory, Policy & Demo Tamper (/api) ───────────────────

_SANDBOX_TABLES: dict[str, tuple[type, str]] = {
    "orders": (Order, "Customer orders (allowlisted for sql_query)"),
    "users": (User, "Customer accounts with sample PII (allowlisted)"),
    "invoices": (Invoice, "Billing records (allowlisted)"),
    "support_tickets": (SupportTicket, "Support tickets (allowlisted)"),
    "emails": (EmailMessage, "Outbox written by approved send_email actions"),
    "internal_secrets": (InternalSecret, "Sensitive API keys — blocked from SQL queries"),
}


def _row_to_dict(row: object) -> dict[str, object]:
    out: dict[str, object] = {}
    for col in row.__table__.columns:  # type: ignore[attr-defined]
        val = getattr(row, col.name)
        out[col.name] = val.isoformat() if hasattr(val, "isoformat") else val
    return out


def _is_table_blocked(name: str, sql_cfg: SqlFirewallConfig) -> bool:
    """Return True when a table matches blocked_tables or is outside allowed_tables."""
    low = name.lower()
    if any(fnmatchcase(low, pat) for pat in sql_cfg.blocked_tables):
        return True
    return not any(fnmatchcase(low, pat) for pat in sql_cfg.allowed_tables)


@router.get("/api/sandbox/tables", response_model=list[SandboxTableInfo], dependencies=[Depends(require_api_key)])
def list_sandbox_tables(request: Request, db: Session = Depends(get_db)) -> list[SandboxTableInfo]:
    """List demo sandbox tables with live row counts and SQL-policy status."""
    sql_cfg = request.app.state.policy.sql_firewall
    result: list[SandboxTableInfo] = []
    for name, (model, desc) in _SANDBOX_TABLES.items():
        count = int(db.scalar(select(func.count()).select_from(model)) or 0)
        result.append(
            SandboxTableInfo(
                name=name,
                row_count=count,
                blocked_from_sql=_is_table_blocked(name, sql_cfg),
                description=desc,
            )
        )
    return result


@router.get("/api/sandbox/tables/{table_name}", response_model=SandboxTableRowsResponse, dependencies=[Depends(require_api_key)])
def get_sandbox_table_rows(
    table_name: str,
    request: Request,
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
) -> SandboxTableRowsResponse:
    """Return read-only rows for an allowlisted demo sandbox table."""
    entry = _SANDBOX_TABLES.get(table_name)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"Unknown sandbox table '{table_name}'.")
    model, _desc = entry
    sql_cfg = request.app.state.policy.sql_firewall
    columns = [c.name for c in model.__table__.columns]  # type: ignore[attr-defined]
    total = int(db.scalar(select(func.count()).select_from(model)) or 0)
    rows = db.scalars(select(model).order_by(model.id.asc()).limit(limit)).all()  # type: ignore[attr-defined]
    return SandboxTableRowsResponse(
        table_name=table_name,
        blocked_from_sql=_is_table_blocked(table_name, sql_cfg),
        total_rows=total,
        columns=columns,
        rows=[_row_to_dict(r) for r in rows],
    )


@router.get("/api/memory", response_model=list[ThreatMemoryItem], dependencies=[Depends(require_api_key)])
def list_threat_memory(
    limit: int = Query(default=100, ge=1, le=300),
    db: Session = Depends(get_db),
) -> list[ThreatMemory]:
    """List learned threat and verified-benign entries (omitting embedding vectors)."""
    stmt = select(ThreatMemory).order_by(ThreatMemory.id.desc()).limit(limit)
    return list(db.scalars(stmt).all())


@router.delete("/api/memory/{entry_id}", status_code=204, dependencies=[Depends(require_api_key)])
def delete_threat_memory_entry(entry_id: int, db: Session = Depends(get_db)) -> Response:
    """Delete one threat/benign memory entry and invalidate the NumPy vector cache."""
    row = db.get(ThreatMemory, entry_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Memory entry {entry_id} not found.")
    db.delete(row)
    db.commit()
    invalidate_threat_index(db.get_bind())
    return Response(status_code=204)


def _build_owasp_agentic_controls(policy: PolicyConfig) -> list[OwaspControlEntry]:
    return [
        OwaspControlEntry(
            id="ASI01",
            name="Agent Goal Hijack",
            status="enforced" if policy.ai_firewall.enabled else "disabled",
            controls="5-stage Normalizer + Local INT8 ONNX Classifier + Outbound IPI Scan",
        ),
        OwaspControlEntry(
            id="ASI02",
            name="Tool Misuse & Exploitation",
            status="enforced" if (policy.sql_firewall.enabled or policy.tools.default_action == "deny") else "disabled",
            controls="Default-Deny Tool Policy + sqlglot AST Firewall + Outbound DLP",
        ),
        OwaspControlEntry(
            id="ASI03",
            name="Identity & Privilege Abuse",
            status="enforced" if policy.session_taint.enabled else "partial",
            controls="X-API-Key Gate + Rule-of-Two Session Taint",
        ),
        OwaspControlEntry(
            id="ASI04",
            name="Agentic Supply Chain Vulnerabilities",
            status="enforced",
            controls="MCP Manifest Poisoning & Shadowing Scan + SHA-256 Rug-Pull Pinning",
        ),
        OwaspControlEntry(
            id="ASI05",
            name="Unexpected Code Execution",
            status="enforced" if policy.sql_firewall.enabled else "disabled",
            controls="SQL AST Mutation/Function Blocklist + Strict additionalProperties: false Schema Validation",
        ),
        OwaspControlEntry(
            id="ASI06",
            name="Memory & Context Poisoning",
            status="enforced" if policy.ai_firewall.threat_memory_enabled else "disabled",
            controls="Bidirectional Cosine Threat Memory",
        ),
        OwaspControlEntry(
            id="ASI07",
            name="Insecure Inter-Agent Communication",
            status="partial",
            controls="Origin Check + SHA-256 Hash-Chained Audit Ledger on MCP/HTTP Boundary",
        ),
        OwaspControlEntry(
            id="ASI08",
            name="Cascading Failures",
            status="enforced" if policy.rate_limit.enabled else "disabled",
            controls="Per-Session Sliding-Window Rate Limiter & Identical-Call Loop Circuit Breaker",
        ),
        OwaspControlEntry(
            id="ASI09",
            name="Human-Agent Trust Exploitation",
            status="enforced" if policy.approvals.enabled else "disabled",
            controls="Single-Use SHA-256 Fingerprinted HITL Approvals",
        ),
        OwaspControlEntry(
            id="ASI10",
            name="Rogue Agents",
            status="enforced",
            controls="Persistent Global Kill Switch + Advisory-Locked Tamper-Evident Audit Chain",
        ),
    ]


@router.get("/api/policy", response_model=PolicySummaryResponse, dependencies=[Depends(require_api_key)])
def get_policy_summary(request: Request) -> PolicySummaryResponse:
    """Return a clean read-only summary of the active banseki.yaml security policy."""
    policy: PolicyConfig = request.app.state.policy
    ml_meta = get_active_ml_metadata()
    return PolicySummaryResponse(
        version=policy.version,
        default_tool_action=policy.tools.default_action,
        tool_rules={k: v.action for k, v in policy.tools.rules.items()},
        sql_dialect=policy.sql_firewall.dialect,
        allowed_operations=list(policy.sql_firewall.allowed_operations),
        allowed_tables=list(policy.sql_firewall.allowed_tables),
        blocked_tables=list(policy.sql_firewall.blocked_tables),
        blocked_functions=list(policy.sql_firewall.blocked_functions),
        max_limit=policy.sql_firewall.max_limit,
        approvals_ttl_seconds=policy.approvals.ttl_seconds,
        intercept_rules=list(policy.approvals.intercept_rules),
        medium_risk_threshold=policy.ai_firewall.medium_risk_threshold,
        high_risk_threshold=policy.ai_firewall.high_risk_threshold,
        outbound_dlp_mode=policy.ai_firewall.outbound_dlp_mode,
        threat_memory_enabled=policy.ai_firewall.threat_memory_enabled,
        threat_memory_threshold=policy.ai_firewall.threat_memory_threshold,
        ml_model=str(ml_meta["model_label"]),
        onnx_threads=resolve_onnx_intra_op_threads(),
        rate_limit_enabled=policy.rate_limit.enabled,
        rate_limit_window_seconds=policy.rate_limit.window_seconds,
        rate_limit_max_calls=policy.rate_limit.max_calls_per_window,
        rate_limit_max_identical=policy.rate_limit.max_identical_calls,
        owasp_agentic_controls=_build_owasp_agentic_controls(policy),
    )


@router.post("/api/audit/simulate-tamper", response_model=SimulateTamperResponse, dependencies=[Depends(require_api_key)])
def simulate_audit_tamper(db: Session = Depends(get_db)) -> SimulateTamperResponse:
    """Demo helper: alter the newest audit row without updating its hash so Verify Integrity catches it."""
    row = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).first()
    if row is None:
        raise HTTPException(status_code=400, detail="No audit logs yet — inspect a tool call first.")
    marker = " [tampered]"
    if not row.user_prompt.endswith(marker):
        row.user_prompt = f"{row.user_prompt}{marker}"
        db.commit()
    return SimulateTamperResponse(
        tampered=True,
        audit_id=row.id,
        message=f"Altered audit row #{row.id} without recomputing its SHA-256 hash. Click Verify Integrity to detect it.",
    )


# ── Sandbox Reset ──────────────────────────────────────────────────────────

@router.post("/api/sandbox/reset", response_model=SandboxResetResponse, dependencies=[Depends(require_api_key)])
def reset_sandbox(db: Session = Depends(get_db)) -> SandboxResetResponse:
    """Clear logs, approvals, memory, pins, and sent emails; re-seed demo tables."""
    db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_id)"),
        {"lock_id": AUDIT_CHAIN_ADVISORY_LOCK_ID},
    )
    logs_del = db.execute(delete(AuditLog))
    app_del = db.execute(delete(ApprovalRequest))
    for model in (ThreatMemory, PinnedTool, EmailMessage, InternalSecret, SupportTicket, Invoice, Order, User):
        db.execute(delete(model))
    reset_table_sequences(db)
    db.commit()
    invalidate_threat_index(db.get_bind())
    clear_session_taint(db.get_bind())
    clear_rate_limits(db.get_bind())
    seed_orders(db)
    killed = set_killed(db, False)
    chain = verify_chain(db)
    return SandboxResetResponse(
        reset=True,
        audit_logs_cleared=int(logs_del.rowcount or 0),
        approvals_cleared=int(app_del.rowcount or 0),
        killed=killed,
        chain_valid=chain.valid,
    )
