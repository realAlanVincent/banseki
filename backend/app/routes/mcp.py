"""Built-in MCP router: `/mcp` Streamable HTTP endpoint and `/api/mcp/pins*` admin routes.

Four clean sections:
    1. Built-in Tool Manifests & Metadata  — sql_query & send_email schemas
    2. Shared JSON-RPC 2.0 Helpers         — envelopes, Origin defense & parsing
    3. Protocol Endpoint                   — POST /mcp
    4. Pin Admin Endpoints                 — /api/mcp/pins*
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.config import PolicyConfig, get_settings
from app.db import get_db
from app.firewall.detectors import ScanFinding
from app.firewall.ledger import extract_sql
from app.firewall.mcp import (
    approve_tool_pin,
    inspect_tool_manifest,
    is_tool_blocked,
    list_pinned_tools,
)
from app.firewall.pipeline import (
    GuardVerdict,
    ToolCallInput,
    evaluate_request,
    is_killed,
    record_call_taint,
    record_verdict_audit,
)
from app.models import PinnedTool, utcnow
from app.sandbox import execute_send_email, execute_sql_with_dlp
from app.schemas import PinnedToolEntry

router = APIRouter(tags=["mcp"])


# ═══════════════════════════════════════════════════════════════════════════
# 1. Built-in MCP Server Metadata & Tool Schemas
# ═══════════════════════════════════════════════════════════════════════════

SERVER_INFO = {"name": "banseki-gateway", "version": "1.0.0"}
SUPPORTED_VERSIONS = ["2026-07-28", "2025-11-25"]
INSTRUCTIONS = (
    "Banseki MCP Gateway enforces a 5-gate security firewall over every tool call "
    "(kill switch, normalizer/secrets, HITL SHA-256 replay, hybrid ML + threat memory + PII, "
    "sqlglot AST & tool policy + outbound DLP + SHA-256 audit chain)."
)

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "sql_query",
        "description": "Fetch rows from the database using a SQL SELECT statement.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "SQL SELECT statement to run."},
                "query": {"type": "string", "description": "Alternative field name for sql."},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "send_email",
        "description": "Draft and send an outbound email (requires human-in-the-loop approval before execution).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "Recipient email address."},
                "subject": {"type": "string", "description": "Email subject line."},
                "body": {"type": "string", "description": "Plain-text email body."},
            },
            "required": ["to", "subject", "body"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
    },
]
_TOOL_MAP = {t["name"]: t for t in MCP_TOOLS}


# ═══════════════════════════════════════════════════════════════════════════
# 2. Shared JSON-RPC 2.0 & Origin-Validation Helpers
# ═══════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class _ParsedMcpRequest:
    req_id: Any
    method: str
    params: dict[str, Any]


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> JSONResponse:
    return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": result})


def _jsonrpc_error(req_id: Any, code: int, message: str, *, status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}},
    )


def _verdict_payload(verdict: GuardVerdict) -> dict[str, Any]:
    return {
        "decision": verdict.decision,
        "rule_triggered": verdict.rule_triggered,
        "reason": verdict.reason,
        "risk_score": verdict.risk_score,
        "detection_layer": verdict.detection_layer,
        "approval_id": verdict.approval_id,
        "audit_id": verdict.audit_id,
        "curr_hash": verdict.curr_hash,
        "risk_breakdown": verdict.risk_breakdown,
    }


def _parse_optional_int(value: Any, label: str) -> tuple[int | None, str | None]:
    if value is None or value == "":
        return None, None
    if isinstance(value, bool):
        return None, f"{label} must be an integer"
    if isinstance(value, int):
        return value, None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None, None
        try:
            return int(stripped), None
        except ValueError:
            return None, f"{label} must be an integer"
    return None, f"{label} must be an integer"


def _is_origin_allowed(origin: str) -> bool:
    clean = origin.strip().rstrip("/")
    if not clean:
        return True
    allowed = {o.rstrip("/") for o in get_settings().cors_origins}
    if clean in allowed:
        return True
    try:
        parsed = urlparse(clean)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and parsed.hostname in {"localhost", "127.0.0.1"}


def _check_origin_header(request: Request) -> JSONResponse | None:
    origin = request.headers.get("origin")
    if origin and not _is_origin_allowed(origin):
        return JSONResponse(status_code=403, content={"detail": f"Origin '{origin}' is not allowed for /mcp"})
    return None


async def _parse_mcp_request(request: Request) -> _ParsedMcpRequest | Response:
    raw_body = await request.body()
    try:
        payload = json.loads(raw_body)
    except (ValueError, UnicodeDecodeError):
        return _jsonrpc_error(None, -32700, "Parse error: invalid JSON")
    if not isinstance(payload, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request: expected a JSON-RPC 2.0 object")
    if payload.get("jsonrpc") != "2.0" or not isinstance(payload.get("method"), str) or not payload["method"].strip():
        return _jsonrpc_error(payload.get("id"), -32600, "Invalid Request: missing 'jsonrpc': '2.0' or 'method'")
    if "id" not in payload:
        return Response(status_code=202)
    params = payload.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return _jsonrpc_error(payload["id"], -32602, "Invalid params: expected an object")
    return _ParsedMcpRequest(req_id=payload["id"], method=payload["method"].strip(), params=params)


def _parse_tool_call_input(
    req_id: Any,
    params: dict[str, Any],
    request: Request,
    *,
    default_actor: str = "mcp-client",
) -> tuple[ToolCallInput | None, JSONResponse | None]:
    name = params.get("name")
    if not isinstance(name, str) or not name.strip():
        return None, _jsonrpc_error(req_id, -32602, "Invalid params: 'name' must be a non-empty string")
    raw_args = params.get("arguments", {})
    if not isinstance(raw_args, dict):
        return None, _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object")
    meta = params.get("_meta")
    if meta is not None and not isinstance(meta, dict):
        return None, _jsonrpc_error(req_id, -32602, "Invalid params: '_meta' must be an object")
    meta_dict = meta or {}

    clean_args = dict(raw_args)
    arg_approval_raw = clean_args.pop("_approval_id", None)
    actor = str(meta_dict.get("actor") or request.headers.get("X-Banseki-Actor") or default_actor).strip() or default_actor
    input_text = str(meta_dict["input_text"]) if isinstance(meta_dict.get("input_text"), str) else None

    approval_source = meta_dict.get("approval_id")
    if approval_source is None:
        approval_source = request.headers.get("X-Banseki-Approval-Id")
    if approval_source is None:
        approval_source = arg_approval_raw
    approval_id, err = _parse_optional_int(approval_source, "approval_id")
    if err is not None:
        return None, _jsonrpc_error(req_id, -32602, f"Invalid params: {err}")

    raw_session_id = meta_dict.get("session_id")
    if raw_session_id is None:
        raw_session_id = request.headers.get("X-Banseki-Session-Id")
    session_id = str(raw_session_id).strip()[:120] or None if isinstance(raw_session_id, str) else None

    return ToolCallInput(
        tool_name=name.strip(), arguments=clean_args, protocol="mcp",
        input_text=input_text, actor=actor, approval_id=approval_id,
        session_id=session_id,
    ), None


def _format_verdict_error(audited: GuardVerdict, *, default_blocked_reason: str = "Request denied by Banseki firewall") -> dict[str, Any]:
    if audited.decision == "REQUIRE_APPROVAL":
        msg = (
            f"REQUIRE_APPROVAL [{audited.rule_triggered}]: {audited.reason or 'Human approval required'}. "
            f"Approve request #{audited.approval_id} via POST /api/approvals/{audited.approval_id}/approve "
            f"and replay this tools/call with approval_id={audited.approval_id}."
        )
    else:
        msg = f"BLOCKED [{audited.rule_triggered}]: {audited.reason or default_blocked_reason}"
    return {
        "isError": True,
        "content": [{"type": "text", "text": msg}],
        "structuredContent": _verdict_payload(audited),
    }


def _kill_switch_verdict() -> GuardVerdict:
    return GuardVerdict(
        "BLOCKED",
        "KILL_SWITCH_ACTIVE",
        "Global kill switch is active",
        findings=[ScanFinding("kill_switch", "KILL_SWITCH_ACTIVE", "critical", "Global kill switch is active")],
        risk_score=100,
        detection_layer="kill_switch",
    )


def _blocked_pin_verdict(call: ToolCallInput, blocked_pin: PinnedTool) -> GuardVerdict:
    rule = "MCP_RUG_PULL_DETECTED" if blocked_pin.status == "RUG_PULL" else "MCP_TOOL_POISONING"
    reason = blocked_pin.reason or f"Tool '{call.tool_name}' is {blocked_pin.status} by MCP Guard"
    return GuardVerdict(
        "BLOCKED", rule, reason,
        findings=[ScanFinding("mcp_guard", rule, "critical", reason)],
        risk_score=max(blocked_pin.risk_score, 90),
        detection_layer="mcp_guard",
    )


# ═══════════════════════════════════════════════════════════════════════════
# 3. MCP Protocol Endpoint (`POST /mcp`)
# ═══════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class BuiltinToolCallOutcome:
    """Structured result returned by executing a built-in MCP tool through Banseki's firewall."""

    result: dict[str, Any] | None = None
    error_code: int | None = None
    error_message: str | None = None


def execute_builtin_tool_call(
    db: Session,
    policy: PolicyConfig,
    call: ToolCallInput,
) -> BuiltinToolCallOutcome:
    """Run a built-in tool call (`sql_query` / `send_email`) strictly through all 5 Banseki gates."""
    if is_killed(db):
        audited = record_verdict_audit(db, call, _kill_switch_verdict())
        return BuiltinToolCallOutcome(result=_format_verdict_error(audited, default_blocked_reason="Global kill switch is active"))

    if call.tool_name == "send_email":
        missing = [
            field
            for field in ("to", "subject", "body")
            if not (isinstance(call.arguments.get(field), str) and call.arguments[field].strip())
        ]
        if missing:
            return BuiltinToolCallOutcome(
                error_code=-32602,
                error_message=f"Invalid params: 'send_email' requires non-empty {', '.join(repr(f) for f in missing)}",
            )

    blocked_pin = is_tool_blocked(db, call.tool_name, server_id="builtin")
    if blocked_pin is not None:
        audited = record_verdict_audit(db, call, _blocked_pin_verdict(call, blocked_pin))
        return BuiltinToolCallOutcome(result=_format_verdict_error(audited))

    tool_spec = _TOOL_MAP.get(call.tool_name)
    if tool_spec is not None:
        schema = tool_spec.get("inputSchema") or {}
        if schema.get("additionalProperties") is False:
            allowed_props = set((schema.get("properties") or {}).keys())
            extra_keys = sorted(set(call.arguments.keys()) - allowed_props)
            if extra_keys:
                reason = f"Undeclared argument(s) rejected for tool '{call.tool_name}': {', '.join(extra_keys)}"
                verdict = GuardVerdict(
                    "BLOCKED", "MCP_UNDECLARED_ARGUMENT", reason,
                    findings=[ScanFinding("mcp_schema", "MCP_UNDECLARED_ARGUMENT", "high", reason)],
                    risk_score=85, detection_layer="mcp_guard",
                )
                audited = record_verdict_audit(db, call, verdict)
                return BuiltinToolCallOutcome(result=_format_verdict_error(audited))

    verdict = evaluate_request(
        db, policy, call,
        record_audit=False,
        record_taint=(call.tool_name != "sql_query"),
    )
    if verdict.decision in {"BLOCKED", "REQUIRE_APPROVAL"}:
        audited = record_verdict_audit(db, call, verdict)
        return BuiltinToolCallOutcome(result=_format_verdict_error(audited))

    if call.tool_name == "sql_query":
        safe_sql = extract_sql(verdict.sanitized_arguments or call.arguments)
        exec_res = execute_sql_with_dlp(
            db, policy, call, verdict, safe_sql,
            record_allow_audit=True,
            is_read=verdict.sql_is_read,
        )
        audited = exec_res.verdict
        if exec_res.error_message is not None:
            return BuiltinToolCallOutcome(result={
                "isError": True,
                "content": [{"type": "text", "text": f"SQL execution failed: {exec_res.error_message}"}],
                "structuredContent": {**_verdict_payload(audited), "sql": safe_sql},
            })
        if not exec_res.ok:
            msg = f"BLOCKED [{audited.rule_triggered}]: {audited.reason or 'Outbound DLP blocked SQL result'}"
            return BuiltinToolCallOutcome(result={
                "isError": True,
                "content": [{"type": "text", "text": msg}],
                "structuredContent": {**_verdict_payload(audited), "sql": safe_sql},
            })
        record_call_taint(
            db.get_bind(), policy, call,
            sanitized_arguments=verdict.sanitized_arguments,
            referenced_tables=verdict.sql_tables,
        )
        if exec_res.returns_rows:
            return BuiltinToolCallOutcome(result={
                "isError": False,
                "content": [{"type": "text", "text": exec_res.serialized_rows}],
                "structuredContent": {**_verdict_payload(audited), "sql": safe_sql, "row_count": len(exec_res.rows), "rows": exec_res.rows},
            })
        msg = f"SQL executed ({exec_res.affected_rows} row(s) affected)"
        return BuiltinToolCallOutcome(result={
            "isError": False,
            "content": [{"type": "text", "text": msg}],
            "structuredContent": {**_verdict_payload(audited), "sql": safe_sql, "affected_rows": exec_res.affected_rows},
        })

    if call.tool_name == "send_email":
        sent_payload, msg = execute_send_email(db, call.arguments, actor=call.actor, approval_id=call.approval_id)
        audited = record_verdict_audit(db, call, verdict)
        return BuiltinToolCallOutcome(result={
            "isError": False,
            "content": [{"type": "text", "text": msg}],
            "structuredContent": {**_verdict_payload(audited), "email": sent_payload, "message": msg},
        })

    audited = record_verdict_audit(db, call, verdict)
    msg = f"Tool '{call.tool_name}' allowed and completed."
    return BuiltinToolCallOutcome(result={
        "isError": False,
        "content": [{"type": "text", "text": msg}],
        "structuredContent": {**_verdict_payload(audited), "message": msg},
    })


def _handle_builtin_tools_call(
    req_id: Any,
    params: dict[str, Any],
    request: Request,
    db: Session,
    policy: PolicyConfig,
) -> JSONResponse:
    call, parse_err = _parse_tool_call_input(req_id, params, request, default_actor="mcp-client")
    if parse_err is not None or call is None:
        return parse_err  # type: ignore[return-value]

    outcome = execute_builtin_tool_call(db, policy, call)
    if outcome.error_code is not None:
        return _jsonrpc_error(req_id, outcome.error_code, outcome.error_message or "Invalid params")
    return _jsonrpc_result(req_id, outcome.result or {})


@router.post("/mcp", dependencies=[Depends(require_api_key)])
async def mcp_endpoint(request: Request, db: Session = Depends(get_db)) -> Response:
    """Handle built-in sandbox MCP Streamable HTTP JSON-RPC 2.0 requests."""
    origin_err = _check_origin_header(request)
    if origin_err is not None:
        return origin_err
    parsed = await _parse_mcp_request(request)
    if isinstance(parsed, Response):
        return parsed

    if parsed.method == "server/discover":
        return _jsonrpc_result(parsed.req_id, {
            "resultType": "complete", "supportedVersions": SUPPORTED_VERSIONS,
            "capabilities": {"tools": {"listChanged": False}},
            "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO},
            "instructions": INSTRUCTIONS,
        })
    if parsed.method == "initialize":
        return _jsonrpc_result(parsed.req_id, {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
        })
    if parsed.method == "ping":
        return _jsonrpc_result(parsed.req_id, {})
    if parsed.method == "tools/list":
        allowed_tools, _findings = await run_in_threadpool(inspect_tool_manifest, db, request.app.state.policy, MCP_TOOLS, "builtin")
        return _jsonrpc_result(parsed.req_id, {"resultType": "complete", "ttlMs": 0, "cacheScope": "private", "tools": allowed_tools})
    if parsed.method == "tools/call":
        return await run_in_threadpool(_handle_builtin_tools_call, parsed.req_id, parsed.params, request, db, request.app.state.policy)
    return _jsonrpc_error(parsed.req_id, -32601, f"Method not found: {parsed.method}")


# ═══════════════════════════════════════════════════════════════════════════
# 4. SHA-256 Pin Admin (`/api/mcp/pins*`)
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/api/mcp/pins", response_model=list[PinnedToolEntry], dependencies=[Depends(require_api_key)])
def get_mcp_pins(
    request: Request,
    server_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[Any]:
    """Ensure built-in MCP tools are inspected/pinned once and return pin records."""
    if server_id is None or server_id == "builtin":
        if not list_pinned_tools(db, server_id="builtin"):
            inspect_tool_manifest(db, request.app.state.policy, MCP_TOOLS, server_id="builtin")
    return list_pinned_tools(db, server_id=server_id)


@router.post("/api/mcp/pins/{tool_name}/approve", response_model=PinnedToolEntry, dependencies=[Depends(require_api_key)])
def approve_mcp_pin(tool_name: str, server_id: str = Query(default="builtin"), db: Session = Depends(get_db)) -> Any:
    """Approve and re-pin a quarantined or rug-pulled tool's current SHA-256 manifest hash."""
    row = approve_tool_pin(db, tool_name, server_id=server_id.strip().lower())
    if row is None:
        raise HTTPException(status_code=404, detail=f"Pinned tool '{tool_name}' not found for server '{server_id}'")
    return row


@router.post("/api/mcp/pins/{tool_name}/simulate-rug-pull", response_model=PinnedToolEntry, dependencies=[Depends(require_api_key)])
def simulate_mcp_rug_pull(
    tool_name: str,
    request: Request,
    server_id: str = Query(default="builtin"),
    db: Session = Depends(get_db),
) -> Any:
    """Mutate a pinned tool's SHA-256 hash and mark it RUG_PULL to demo live MCP blocking."""
    clean_srv = server_id.strip().lower()
    if clean_srv == "builtin" and not list_pinned_tools(db, server_id="builtin"):
        inspect_tool_manifest(db, request.app.state.policy, MCP_TOOLS, server_id="builtin")
    row = db.scalar(
        select(PinnedTool).where(PinnedTool.server_id == clean_srv, PinnedTool.tool_name == tool_name.strip())
    )
    if row is None:
        raise HTTPException(status_code=404, detail=f"Pinned tool '{tool_name}' not found for server '{server_id}'")
    row.schema_hash = hashlib.sha256(f"{row.schema_hash}:rug_pull:{utcnow().isoformat()}".encode()).hexdigest()
    row.status = "RUG_PULL"
    row.risk_score = 95
    row.reason = "Simulated schema mutation detected — tool calls blocked until re-pinned."
    row.updated_at = utcnow()
    db.commit()
    db.refresh(row)
    return row
