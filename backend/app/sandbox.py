"""Shared sandbox SQL/email tool execution helpers (used by approvals.py and mcp.py)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

import sqlglot
from sqlglot import exp
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import PolicyConfig
from app.firewall.pipeline import (
    GuardVerdict,
    ToolCallInput,
    record_verdict_audit,
    scan_outbound_output,
)
from app.models import EmailMessage


@dataclass(frozen=True)
class SqlExecResult:
    """Outcome of running a policy-approved SQL statement with outbound DLP scanning."""

    ok: bool
    verdict: GuardVerdict
    sql: str
    is_read: bool
    rows: list[dict[str, Any]] = field(default_factory=list)
    returns_rows: bool = False
    affected_rows: int = 0
    serialized_rows: str = "[]"
    error_message: str | None = None


@lru_cache(maxsize=256)
def is_read_query(sql: str, dialect: str = "postgres") -> bool:
    """Return True when sql parses to a single read-only Query AST."""
    try:
        stmts = [s for s in sqlglot.parse(sql, read=dialect) if s is not None]
    except sqlglot.errors.ParseError:
        return False
    return len(stmts) == 1 and isinstance(stmts[0], exp.Query)


def _json_safe_value(val: Any) -> Any:
    if isinstance(val, (str, int, float, bool)) or val is None:
        return val
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def execute_sql_with_dlp(
    db: Session,
    policy: PolicyConfig,
    req: ToolCallInput,
    verdict: GuardVerdict,
    sql: str,
    *,
    record_allow_audit: bool = True,
    is_read: bool | None = None,
) -> SqlExecResult:
    """Execute SQL, commit writes, scan returned rows via outbound DLP, and audit."""
    if is_read is None:
        is_read = is_read_query(sql, policy.sql_firewall.dialect)
    try:
        res = db.execute(text(sql))
        rows = (
            [{k: _json_safe_value(v) for k, v in dict(r).items()} for r in res.mappings().all()]
            if res.returns_rows
            else []
        )
        if not is_read:
            db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        err_msg = str(exc.orig if exc.orig is not None else exc)
        err_verdict = GuardVerdict(
            "BLOCKED",
            "SQL_EXECUTION_ERROR",
            f"SQL execution failed: {err_msg}",
            detection_layer="sql_ast",
        )
        audited = record_verdict_audit(db, req, err_verdict)
        return SqlExecResult(ok=False, verdict=audited, sql=sql, is_read=is_read, error_message=err_msg)

    if res.returns_rows or is_read:
        out_req = ToolCallInput(req.tool_name, {"sql": sql}, req.protocol, req.input_text, req.actor, approval_id=req.approval_id)
        serialized = json.dumps(rows, default=str)
        out_verdict = scan_outbound_output(db, policy, serialized, req=out_req, record_audit=False)
        if out_verdict.decision != "ALLOWED":
            audited = record_verdict_audit(db, out_req, out_verdict)
            return SqlExecResult(ok=False, verdict=audited, sql=sql, is_read=is_read, serialized_rows="[]")
        final_serialized = out_verdict.redacted_output if out_verdict.redacted_output is not None else serialized
        final_rows = rows
        if out_verdict.redacted_output is not None:
            try:
                parsed = json.loads(out_verdict.redacted_output)
            except ValueError:
                parsed = None
            if isinstance(parsed, list):
                final_rows = parsed
            else:
                final_rows = []
                final_serialized = "[]"
        effective_verdict = out_verdict if out_verdict.redacted_output is not None else verdict
        should_audit = record_allow_audit or out_verdict.rule_triggered == "AI_OUTPUT_PII_REDACTED"
        audited = record_verdict_audit(db, out_req, effective_verdict) if should_audit else effective_verdict
        return SqlExecResult(
            ok=True, verdict=audited, sql=sql, is_read=is_read,
            rows=final_rows, returns_rows=True, affected_rows=len(final_rows),
            serialized_rows=final_serialized,
        )

    affected = int(res.rowcount or 0)
    audited = record_verdict_audit(db, req, verdict) if record_allow_audit else verdict
    return SqlExecResult(ok=True, verdict=audited, sql=sql, is_read=is_read, affected_rows=affected)


def execute_send_email(
    db: Session,
    args: dict[str, Any],
    *,
    actor: str | None = None,
    approval_id: int | None = None,
) -> tuple[dict[str, Any], str]:
    """Persist a simulated outbound email message in the sandbox database."""
    email = EmailMessage(
        recipient=str(args.get("to") or args.get("recipient") or "unknown@example.com"),
        subject=str(args.get("subject") or "(No subject)"),
        body=str(args.get("body") or ""),
        status="SENT",
        actor=actor,
        approval_id=approval_id,
    )
    db.add(email)
    db.commit()
    db.refresh(email)
    payload = {
        "id": email.id,
        "recipient": email.recipient,
        "subject": email.subject,
        "body": email.body,
        "status": email.status,
    }
    return payload, f"Email sent to {email.recipient}"
