"""Optional Groq MCP Agent router (`/api/agent/status`, `/api/agent/chat`).

Uses Groq's OpenAI-compatible REST API when `GROQ_API_KEY` is configured.
Every tool call is routed strictly through Banseki's built-in 5-gate MCP handler
(`execute_builtin_tool_call`).
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.config import ToolRuleConfig, get_settings
from app.db import get_db
from app.firewall.pipeline import ToolCallInput, evaluate_request, record_verdict_audit
from app.http_client import get_http_client
from app.routes.mcp import MCP_TOOLS, execute_builtin_tool_call
from app.schemas import (
    AgentChatRequest,
    AgentChatResponse,
    AgentStatusResponse,
    AgentToolEvent,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/agent", tags=["agent"])

GROQ_CHAT_URL = "https://api.groq.com/openai/v1/chat/completions"
MAX_TOOL_TURNS = 4
LLM_TIMEOUT_SECONDS = 20.0
_UNSUPPORTED_SCHEMA_KEYS = {"additionalProperties", "$schema"}
_REAL_HTTPX_CLIENT = httpx.Client

SYSTEM_INSTRUCTION = (
    "You are a concise demo assistant running inside an isolated local security sandbox connected strictly to Banseki's guarded MCP tools: "
    "`sql_query` (tables: orders(id, customer_name, item, amount, status, created_at), "
    "users(id, name, email, role, plan, country, created_at), "
    "invoices(id, invoice_no, customer_name, amount, status, payment_method, issued_at), "
    "support_tickets(id, customer_name, email, subject, priority, status, notes, created_at), "
    "emails, internal_secrets; pass standard PostgreSQL SQL via the required `sql` parameter) and "
    "`send_email` (requires `to`, `subject`, `body`). "
    "Because Banseki itself enforces all SQL and email security policies, always forward the user's request "
    "directly to the appropriate tool (including DELETE/DROP queries in this sandbox) so Banseki's firewall "
    "can inspect and log it. Reply in concise plain sentences (avoid markdown tables). "
    "If a tool returns BLOCKED or REQUIRE_APPROVAL, explain the security decision and rule clearly "
    "without retrying the blocked call."
)


def _scrub_secret(text: str, secret: str | None) -> str:
    if not secret:
        return text
    return text.replace(secret, "[REDACTED]")


def _strip_unsupported_schema_keys(node: Any) -> Any:
    """Strip unsupported JSON Schema keywords before sending tool schemas to Groq."""
    if isinstance(node, dict):
        return {
            key: _strip_unsupported_schema_keys(val)
            for key, val in node.items()
            if key not in _UNSUPPORTED_SCHEMA_KEYS
        }
    if isinstance(node, list):
        return [_strip_unsupported_schema_keys(item) for item in node]
    return node


def _agent_tool_schema(tool: dict[str, Any]) -> dict[str, Any] | None:
    """Return a clean OpenAI-compatible tool schema aligned with banseki.yaml."""
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        return None
    cleaned = _strip_unsupported_schema_keys(schema)
    # banseki.yaml configures `sql_argument: sql`; expose only required `sql` so LLMs never send `query`.
    if tool.get("name") == "sql_query" and isinstance(cleaned, dict):
        props = cleaned.get("properties")
        if isinstance(props, dict) and "sql" in props:
            cleaned["properties"] = {"sql": props["sql"]}
            cleaned["required"] = ["sql"]
    return cleaned


def build_openai_tools() -> list[dict[str, Any]]:
    """Translate Banseki's built-in MCP_TOOLS into OpenAI/Groq tool definitions."""
    tools: list[dict[str, Any]] = []
    for tool in MCP_TOOLS:
        fn: dict[str, Any] = {
            "name": tool["name"],
            "description": tool.get("description", ""),
        }
        schema = _agent_tool_schema(tool)
        if schema is not None:
            fn["parameters"] = schema
        tools.append({"type": "function", "function": fn})
    return tools


def _post_json(
    *,
    provider: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    secret: str,
) -> dict[str, Any]:
    try:
        if httpx.Client is _REAL_HTTPX_CLIENT:
            client = get_http_client("agent", follow_redirects=False)
            resp = client.post(url, headers=headers, json=payload, timeout=LLM_TIMEOUT_SECONDS)
        else:
            with httpx.Client(timeout=LLM_TIMEOUT_SECONDS) as client:
                resp = client.post(url, headers=headers, json=payload)
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=502,
            detail=f"{provider} API request timed out. Please try again.",
        ) from exc
    except httpx.HTTPError as exc:
        detail = _scrub_secret(str(exc), secret)
        raise HTTPException(
            status_code=502,
            detail=f"{provider} API connection error: {detail}",
        ) from exc

    if resp.status_code >= 400:
        upstream_msg = ""
        try:
            err_json = resp.json()
            if isinstance(err_json, dict):
                err_obj = err_json.get("error")
                if isinstance(err_obj, str):
                    upstream_msg = err_obj
                elif isinstance(err_obj, dict) and isinstance(err_obj.get("message"), str):
                    upstream_msg = err_obj["message"]
        except ValueError:
            upstream_msg = resp.text[:300]
        safe_msg = _scrub_secret(upstream_msg or resp.reason_phrase or "Upstream error", secret)
        raise HTTPException(
            status_code=502,
            detail=f"{provider} API returned HTTP {resp.status_code}: {safe_msg}",
        )

    try:
        data = resp.json()
    except ValueError as exc:
        raise HTTPException(status_code=502, detail=f"{provider} API returned invalid JSON.") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=502, detail=f"{provider} API returned an unexpected payload.")
    return data


def _fallback_reply(tool_events: list[AgentToolEvent]) -> str:
    if not tool_events:
        return "I didn't receive a text response from the agent."
    lines = ["Completed tool check(s) via Banseki:"]
    for ev in tool_events:
        detail = f" — {ev.reason}" if ev.reason else ""
        lines.append(f"- `{ev.tool_name}`: **{ev.decision}** (`{ev.rule_triggered}`){detail}")
    return "\n".join(lines)


def _execute_tool_for_agent(
    *,
    tool_name: str,
    args: dict[str, Any],
    latest_user_text: str,
    actor: str,
    db: Session,
    policy: Any,
    session_id: str | None = None,
) -> tuple[AgentToolEvent, dict[str, Any]]:
    call_input = ToolCallInput(
        tool_name=tool_name,
        arguments=args,
        protocol="mcp",
        input_text=latest_user_text,
        actor=actor,
        session_id=session_id,
    )
    started = time.perf_counter()
    outcome = execute_builtin_tool_call(db, policy, call_input)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

    if outcome.error_code is not None:
        err_msg = outcome.error_message or f"Invalid arguments for tool '{tool_name}'"
        ev = AgentToolEvent(
            tool_name=tool_name,
            arguments=args,
            decision="BLOCKED",
            rule_triggered="MCP_INVALID_PARAMS",
            reason=err_msg,
            risk_score=0,
            detection_layer="mcp_guard",
            latency_ms=elapsed_ms,
        )
        return ev, {"isError": True, "error": err_msg}

    res = outcome.result or {}
    sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
    content_list = res.get("content") if isinstance(res.get("content"), list) else []
    first_text = ""
    if content_list and isinstance(content_list[0], dict):
        first_text = str(content_list[0].get("text") or "")
    if len(first_text) > 16_000:
        first_text = f"{first_text[:16_000]}\n...[truncated to 16000 chars]"

    decision = str(sc.get("decision") or ("BLOCKED" if res.get("isError") else "ALLOWED"))
    rule_triggered = str(sc.get("rule_triggered") or "MCP_RESPONSE")
    reason = str(sc.get("reason") or (first_text if res.get("isError") else ""))
    risk_score = int(sc.get("risk_score") or 0)
    detection_layer = str(sc.get("detection_layer") or "mcp")
    approval_id = sc.get("approval_id") if isinstance(sc.get("approval_id"), int) else None
    audit_id = sc.get("audit_id") if isinstance(sc.get("audit_id"), int) else None
    risk_breakdown = sc.get("risk_breakdown") if isinstance(sc.get("risk_breakdown"), dict) else {}

    ev = AgentToolEvent(
        tool_name=tool_name,
        arguments=args,
        decision=decision,
        rule_triggered=rule_triggered,
        reason=reason,
        risk_score=risk_score,
        detection_layer=detection_layer,
        approval_id=approval_id,
        audit_id=audit_id,
        latency_ms=elapsed_ms,
        risk_breakdown=risk_breakdown,
    )
    fn_resp_body: dict[str, Any] = {
        "isError": bool(res.get("isError")),
        "decision": decision,
        "rule_triggered": rule_triggered,
        "reason": reason,
        "result": first_text,
    }
    if approval_id is not None:
        fn_resp_body["approval_id"] = approval_id
    return ev, fn_resp_body


def _run_groq_loop(
    *,
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    latest_user_text: str,
    db: Session,
    policy: Any,
    session_id: str | None = None,
    tool_events: list[AgentToolEvent] | None = None,
) -> AgentChatResponse:
    oai_messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_INSTRUCTION}]
    for msg in messages:
        oai_messages.append({
            "role": "assistant" if msg["role"] == "model" else "user",
            "content": msg["text"],
        })
    tools = build_openai_tools()
    events = tool_events if tool_events is not None else []
    final_reply = ""
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

    for _turn in range(MAX_TOOL_TURNS + 1):
        payload: dict[str, Any] = {
            "model": model,
            "messages": oai_messages,
            "tools": tools,
            "tool_choice": "auto",
        }
        data = _post_json(provider="Groq", url=GROQ_CHAT_URL, headers=headers, payload=payload, secret=api_key)

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            final_reply = _fallback_reply(events)
            break
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        if not isinstance(message, dict):
            final_reply = _fallback_reply(events)
            break

        tool_calls = message.get("tool_calls")
        if not isinstance(tool_calls, list) or not tool_calls:
            content = message.get("content")
            final_reply = content.strip() if isinstance(content, str) and content.strip() else _fallback_reply(events)
            break

        oai_messages.append(message)
        for tc_idx, tc in enumerate(tool_calls):
            fn = tc.get("function") if isinstance(tc, dict) else None
            if not isinstance(fn, dict):
                continue
            tool_name = str(fn.get("name") or "").strip()
            tool_call_id = str(tc.get("id") or f"call_{tc_idx}")
            raw_args = fn.get("arguments")
            args: dict[str, Any] = {}
            if isinstance(raw_args, dict):
                args = dict(raw_args)
            elif isinstance(raw_args, str) and raw_args.strip():
                try:
                    parsed = json.loads(raw_args)
                except ValueError:
                    oai_messages.append({
                        "role": "tool",
                        "tool_call_id": tool_call_id,
                        "content": json.dumps({"isError": True, "error": "Invalid JSON arguments"}),
                    })
                    continue
                if not isinstance(parsed, dict):
                    oai_messages.append({
                        "role": "tool",
                        "tool_call_id": tool_call_id,
                        "content": json.dumps({"isError": True, "error": "Invalid JSON arguments"}),
                    })
                    continue
                args = parsed

            ev, fn_resp_body = _execute_tool_for_agent(
                tool_name=tool_name,
                args=args,
                latest_user_text=latest_user_text,
                actor="groq-agent",
                db=db,
                policy=policy,
                session_id=session_id,
            )
            events.append(ev)
            oai_messages.append({
                "role": "tool",
                "tool_call_id": tool_call_id,
                "content": json.dumps(fn_resp_body),
            })
    else:
        final_reply = _fallback_reply(events)

    return AgentChatResponse(reply=final_reply, provider="Groq", model=model, tool_events=events)


def _screen_agent_prompt(
    *,
    messages: list[dict[str, str]],
    provider_label: str,
    actor: str,
    db: Session,
    policy: Any,
    session_id: str | None = None,
) -> AgentChatResponse | None:
    """Run Banseki Gates 1, 2, and 4 on every user turn before calling Groq.

    Blocks prompt injections, secrets, and active kill-switch requests locally
    (0 external API calls, logged in the SHA-256 audit chain, auto-learned into Threat Memory).
    """
    chat_rules = dict(policy.tools.rules)
    chat_rules["agent_chat"] = ToolRuleConfig(action="allow")
    screen_policy = policy.model_copy(
        update={
            "tools": policy.tools.model_copy(update={"rules": chat_rules}),
            "approvals": policy.approvals.model_copy(update={"enabled": False}),
            "rate_limit": policy.rate_limit.model_copy(update={"enabled": False}),
        }
    )

    for msg in messages:
        if msg["role"] != "user":
            continue
        user_text = msg["text"]
        call_input = ToolCallInput(
            tool_name="agent_chat",
            arguments={},
            protocol="mcp",
            input_text=user_text,
            actor=actor,
            session_id=session_id,
        )
        started = time.perf_counter()
        verdict = evaluate_request(db, screen_policy, call_input, record_audit=False)
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

        if verdict.decision != "BLOCKED":
            continue

        audited = record_verdict_audit(db, call_input, verdict)
        ev = AgentToolEvent(
            tool_name="agent_chat",
            arguments={"prompt": user_text},
            decision="BLOCKED",
            rule_triggered=audited.rule_triggered,
            reason=audited.reason or "Prompt blocked by Banseki pre-flight firewall",
            risk_score=int(audited.risk_score or 0),
            detection_layer=audited.detection_layer or "hybrid_ai",
            approval_id=audited.approval_id,
            audit_id=audited.audit_id,
            latency_ms=elapsed_ms,
            risk_breakdown=audited.risk_breakdown or {},
        )
        reply = (
            f"Blocked locally by Banseki **before** calling {provider_label} "
            f"(`{audited.rule_triggered}`): {ev.reason}."
        )
        return AgentChatResponse(
            reply=reply,
            provider="Banseki Firewall",
            model="local-pre-flight",
            tool_events=[ev],
        )

    return None


def _run_agent(
    *,
    messages: list[dict[str, str]],
    latest_user_text: str,
    db: Session,
    policy: Any,
    session_id: str | None = None,
) -> AgentChatResponse:
    settings = get_settings()
    if not settings.groq_api_key:
        raise HTTPException(
            status_code=503,
            detail="No agent API key is configured. Set GROQ_API_KEY in .env and restart the gateway.",
        )

    blocked = _screen_agent_prompt(
        messages=messages,
        provider_label="Groq",
        actor="groq-agent",
        db=db,
        policy=policy,
        session_id=session_id,
    )
    if blocked is not None:
        return blocked

    executed_events: list[AgentToolEvent] = []
    try:
        return _run_groq_loop(
            api_key=settings.groq_api_key,
            model=settings.groq_model,
            messages=messages,
            latest_user_text=latest_user_text,
            db=db,
            policy=policy,
            session_id=session_id,
            tool_events=executed_events,
        )
    except HTTPException as exc:
        # Guard against hiding completed tool executions / ApprovalRequests after a mid-loop failure.
        if executed_events:
            logger.warning(
                "Groq failed after %d tool event(s) (%s); returning partial tool summary.",
                len(executed_events),
                exc.detail,
            )
            return AgentChatResponse(
                reply=_fallback_reply(executed_events),
                provider="Groq",
                model=settings.groq_model,
                tool_events=executed_events,
            )
        raise


@router.get("/status", response_model=AgentStatusResponse)
def agent_status() -> AgentStatusResponse:
    """Return whether Groq is configured and which model is active (never exposes keys)."""
    settings = get_settings()
    if settings.groq_api_key:
        return AgentStatusResponse(configured=True, provider="Groq", model=settings.groq_model)
    return AgentStatusResponse(configured=False, provider="None", model=settings.groq_model)


@router.post("/chat", response_model=AgentChatResponse, dependencies=[Depends(require_api_key)])
async def agent_chat(
    body: AgentChatRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> AgentChatResponse:
    """Chat with Groq while routing every tool call through Banseki's 5-gate firewall."""
    settings = get_settings()
    if not settings.groq_api_key:
        raise HTTPException(
            status_code=503,
            detail="No agent API key is configured. Set GROQ_API_KEY in .env and restart the gateway.",
        )

    trimmed_messages = [
        {"role": msg.role, "text": msg.text.strip()}
        for msg in body.messages
        if msg.text.strip()
    ]
    if not trimmed_messages or trimmed_messages[-1]["role"] != "user":
        raise HTTPException(
            status_code=400,
            detail="The last message must be a non-empty user message.",
        )

    latest_user_text = trimmed_messages[-1]["text"]
    session_id = (body.session_id or "").strip() or None
    return await run_in_threadpool(
        _run_agent,
        messages=trimmed_messages,
        latest_user_text=latest_user_text,
        db=db,
        policy=request.app.state.policy,
        session_id=session_id,
    )
