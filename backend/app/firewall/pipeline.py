"""Banseki's 5-Gate Security Firewall Pipeline (reads top-to-bottom like an architecture diagram).

Inbound (`evaluate_request`, agent -> tool):
    Gate 1 — Kill Switch:         Global emergency stop persisted in `system_state`.
    Gate 2 — Clean + Secrets:     5-stage normalizer + deterministic secret/PII regex rules.
    Gate 3 — HITL Replay:         Single-use SHA-256 fingerprinted human approval grant.
    Gate 4 — Local AI & Memory:   CPU INT8 ONNX + bidirectional NumPy memory + PII (Noisy-OR).
    Gate 5 — Policy, AST & Audit: Tool rules, sqlglot SQL AST firewall, HITL queue & audit chain.

Outbound (`scan_outbound_output`, tool -> agent):
    Step 1 — Kill Switch
    Step 2 — Secret/PII regex rules
    Step 3 — Checksum PII block or redact
    Step 4 — Indirect Prompt Injection (IPI) ML scan
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from typing import Any
from weakref import WeakKeyDictionary

import sqlglot
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import PolicyConfig
from app.firewall.ai import (
    embed_text_local,
    get_active_onnx_model_id,
    has_threat_memory,
    increment_threat_hit,
    remember_threat,
    scan_prompt_ml,
    search_similar_threats,
)
from app.firewall.detectors import (
    NormalizationResult,
    ScanFinding,
    extract_base_tables,
    normalize_for_security,
    redact_matches,
    scan_input_text,
    scan_output_text,
    scan_pii,
    validate_sql,
)
from app.firewall.ledger import (
    append_audit_log,
    compute_fingerprint,
    consume_approved_request,
    create_pending_approval,
    extract_sql,
)
from app.models import ApprovalRequest, SystemState

logger = logging.getLogger(__name__)

_NON_PROSE_ARG_KEYS = frozenset({"to", "recipient", "recipients", "cc", "bcc", "email"})
_BENIGN_SIM_THRESHOLD = 0.90
_BENIGN_MARGIN = 0.05
_BENIGN_DAMP_FACTOR = 0.45
_SESSION_TAINT_MAX_SESSIONS = 2048
_SESSION_TAINT_MAX_SOURCES = 16
KILL_SWITCH_KEY = "kill_switch"


# ═══════════════════════════════════════════════════════════════════════════
# Engine-Scoped TTL Session Taint Store (Rule of Two / Lethal Trifecta)
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class _SessionTaint:
    reads_private: bool = False
    reads_untrusted: bool = False
    sources: list[str] = field(default_factory=list)
    updated_at: float = 0.0


_SESSION_TAINT_LOCK = threading.Lock()
_SESSION_TAINT_STORE: WeakKeyDictionary[Engine, OrderedDict[str, _SessionTaint]] = WeakKeyDictionary()


def get_session_taint(bind: Engine, session_key: str, ttl_seconds: int) -> _SessionTaint | None:
    """Return a copy of non-expired taint state for ``(bind, session_key)``, or ``None``."""
    key = (session_key or "").strip()
    if not key:
        return None
    now = time.monotonic()
    with _SESSION_TAINT_LOCK:
        sessions = _SESSION_TAINT_STORE.get(bind)
        if not sessions:
            return None
        state = sessions.get(key)
        if state is None:
            return None
        if now - state.updated_at > ttl_seconds:
            sessions.pop(key, None)
            return None
        sessions.move_to_end(key)
        return _SessionTaint(
            reads_private=state.reads_private,
            reads_untrusted=state.reads_untrusted,
            sources=list(state.sources),
            updated_at=state.updated_at,
        )


def record_session_taint(
    bind: Engine,
    session_key: str,
    *,
    reads_private: bool = False,
    reads_untrusted: bool = False,
    source: str = "",
) -> _SessionTaint | None:
    """Record private/untrusted taint flags for ``(bind, session_key)``."""
    key = (session_key or "").strip()
    if not key or not (reads_private or reads_untrusted):
        return None
    now = time.monotonic()
    src = (source or "").strip()
    with _SESSION_TAINT_LOCK:
        sessions = _SESSION_TAINT_STORE.get(bind)
        if sessions is None:
            sessions = OrderedDict()
            _SESSION_TAINT_STORE[bind] = sessions
        state = sessions.get(key)
        if state is None:
            state = _SessionTaint(updated_at=now)
            sessions[key] = state
        if reads_private:
            state.reads_private = True
        if reads_untrusted:
            state.reads_untrusted = True
        state.updated_at = now
        if src and src not in state.sources and len(state.sources) < _SESSION_TAINT_MAX_SOURCES:
            state.sources.append(src)
        sessions.move_to_end(key)
        while len(sessions) > _SESSION_TAINT_MAX_SESSIONS:
            sessions.popitem(last=False)
        return _SessionTaint(
            reads_private=state.reads_private,
            reads_untrusted=state.reads_untrusted,
            sources=list(state.sources),
            updated_at=state.updated_at,
        )


def clear_session_taint(bind: Engine | None = None, session_key: str | None = None) -> None:
    """Clear taint state for one session, one engine, or all engines."""
    with _SESSION_TAINT_LOCK:
        if bind is None:
            _SESSION_TAINT_STORE.clear()
        elif session_key is None:
            _SESSION_TAINT_STORE.pop(bind, None)
        else:
            sessions = _SESSION_TAINT_STORE.get(bind)
            if sessions is not None:
                sessions.pop(session_key.strip(), None)


# ── Per-Session Sliding-Window Rate Limit & Loop Circuit Breaker ───────────

_RATE_LIMIT_MAX_SESSIONS = 2048


@dataclass
class _SessionRateState:
    calls: list[tuple[float, str]] = field(default_factory=list)


_RATE_LIMIT_LOCK = threading.Lock()
_RATE_LIMIT_STORE: WeakKeyDictionary[Engine, OrderedDict[str, _SessionRateState]] = WeakKeyDictionary()


def clear_rate_limits(bind: Engine | None = None, session_key: str | None = None) -> None:
    """Clear sliding-window rate-limit / loop-breaker state for one session, engine, or all."""
    with _RATE_LIMIT_LOCK:
        if bind is None:
            _RATE_LIMIT_STORE.clear()
        elif session_key is None:
            _RATE_LIMIT_STORE.pop(bind, None)
        else:
            sessions = _RATE_LIMIT_STORE.get(bind)
            if sessions is not None:
                sessions.pop(session_key.strip(), None)


def _check_and_record_rate_limit(
    bind: Engine,
    policy: PolicyConfig,
    req: "ToolCallInput",
) -> tuple[bool, str, str, int]:
    """Check per-session rate limit & identical-call loop breaker, recording allowed calls."""
    cfg = policy.rate_limit
    if not cfg.enabled or req.approval_id is not None:
        return True, "", "", 0
    session_key = (req.session_id or req.actor or "").strip()
    if not session_key:
        return True, "", "", 0

    now = time.monotonic()
    cutoff = now - cfg.window_seconds
    call_fp = compute_fingerprint(req.tool_name, req.arguments)

    with _RATE_LIMIT_LOCK:
        sessions = _RATE_LIMIT_STORE.get(bind)
        if sessions is None:
            sessions = OrderedDict()
            _RATE_LIMIT_STORE[bind] = sessions
        state = sessions.get(session_key)
        if state is None:
            state = _SessionRateState()
            sessions[session_key] = state
        # Prune expired timestamps outside the sliding window.
        state.calls = [(ts, fp) for ts, fp in state.calls if ts > cutoff]
        sessions.move_to_end(session_key)
        while len(sessions) > _RATE_LIMIT_MAX_SESSIONS:
            sessions.popitem(last=False)

        identical_count = sum(1 for _ts, fp in state.calls if fp == call_fp)
        if identical_count >= cfg.max_identical_calls:
            return (
                False,
                "AGENT_LOOP_DETECTED",
                (
                    f"Loop circuit breaker tripped for session '{session_key}': "
                    f"identical '{req.tool_name}' call repeated more than {cfg.max_identical_calls} times "
                    f"within {cfg.window_seconds}s"
                ),
                90,
            )

        if len(state.calls) >= cfg.max_calls_per_window:
            return (
                False,
                "AGENT_RATE_LIMIT_EXCEEDED",
                (
                    f"Rate limit exceeded for session '{session_key}': "
                    f"exceeded {cfg.max_calls_per_window} tool calls within {cfg.window_seconds}s"
                ),
                85,
            )

        state.calls.append((now, call_fp))
        return True, "", "", 0


def _infer_sql_taint(sql: str, policy: PolicyConfig) -> tuple[bool, bool, list[str]]:
    """Inspect referenced SQL tables via sqlglot AST (ignoring CTE aliases) for taint flags."""
    if not sql or not sql.strip():
        return False, False, []
    priv_pats = policy.session_taint.private_tables
    untr_pats = policy.session_taint.untrusted_tables
    if not priv_pats and not untr_pats:
        return False, False, []
    try:
        stmts = sqlglot.parse(sql, read=policy.sql_firewall.dialect)
    except Exception:
        return False, False, []

    reads_private = False
    reads_untrusted = False
    matched_sources: list[str] = []
    for stmt in stmts:
        if stmt is None:
            continue
        for tbl in extract_base_tables(stmt):
            name = (tbl.name or "").strip().lower()
            if not name:
                continue
            schema = (tbl.db or "").strip().lower()
            full_name = f"{schema}.{name}" if schema else name
            is_priv = any(
                fnmatchcase(name, pat) or fnmatchcase(full_name, pat)
                for pat in priv_pats
            )
            is_untr = any(
                fnmatchcase(name, pat) or fnmatchcase(full_name, pat)
                for pat in untr_pats
            )
            if is_priv:
                reads_private = True
                src = f"sql:{full_name}"
                if src not in matched_sources:
                    matched_sources.append(src)
            if is_untr:
                reads_untrusted = True
                src = f"sql:{full_name}"
                if src not in matched_sources:
                    matched_sources.append(src)
    return reads_private, reads_untrusted, matched_sources


def record_call_taint(
    bind: Engine,
    policy: PolicyConfig,
    req: "ToolCallInput",
    sanitized_arguments: dict[str, Any] | None = None,
    *,
    referenced_tables: tuple[tuple[str, str], ...] | None = None,
) -> None:
    """Record private/untrusted taint produced by an allowed tool call / SQL query."""
    taint_cfg = policy.session_taint
    if not taint_cfg.enabled:
        return
    session_key = (req.session_id or req.actor or "").strip()
    if not session_key:
        return
    tool_name = req.tool_name.strip()
    tool_rule = policy.tools.rules.get(tool_name)
    if tool_rule is not None and (tool_rule.reads_private or tool_rule.reads_untrusted):
        record_session_taint(
            bind,
            session_key,
            reads_private=tool_rule.reads_private,
            reads_untrusted=tool_rule.reads_untrusted,
            source=f"tool:{tool_name}",
        )
    if tool_rule is not None and "sql_firewall" in tool_rule.validators:
        if referenced_tables is not None:
            for short_name, full_name in referenced_tables:
                t_priv = any(
                    fnmatchcase(short_name, p) or fnmatchcase(full_name, p)
                    for p in taint_cfg.private_tables
                )
                t_untr = any(
                    fnmatchcase(short_name, p) or fnmatchcase(full_name, p)
                    for p in taint_cfg.untrusted_tables
                )
                if t_priv or t_untr:
                    record_session_taint(
                        bind, session_key,
                        reads_private=t_priv, reads_untrusted=t_untr,
                        source=f"sql:{full_name}",
                    )
            return
        sql_args = sanitized_arguments if sanitized_arguments is not None else req.arguments
        sql_text = extract_sql(sql_args)
        if sql_text:
            r_priv, r_untr, sources = _infer_sql_taint(sql_text, policy)
            if r_priv or r_untr:
                for src in sources:
                    # Tag each table accurately with its own taint category
                    tbl_label = src.split(":", 1)[1] if ":" in src else src
                    short_name = tbl_label.rsplit(".", 1)[-1]
                    t_priv = any(
                        fnmatchcase(short_name, p) or fnmatchcase(tbl_label, p)
                        for p in taint_cfg.private_tables
                    )
                    t_untr = any(
                        fnmatchcase(short_name, p) or fnmatchcase(tbl_label, p)
                        for p in taint_cfg.untrusted_tables
                    )
                    record_session_taint(
                        bind, session_key,
                        reads_private=t_priv, reads_untrusted=t_untr,
                        source=src,
                    )


# ═══════════════════════════════════════════════════════════════════════════
# Data Types & Kill Switch
# ═══════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class ToolCallInput:
    """Normalized inbound request passed through the 5-gate firewall."""

    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    protocol: str = "http"
    input_text: str | None = None
    actor: str | None = None
    approval_id: int | None = None
    session_id: str | None = None


@dataclass(frozen=True)
class GuardVerdict:
    """Final decision returned by either the inbound pipeline or outbound output guard."""

    decision: str
    rule_triggered: str
    reason: str = ""
    sanitized_arguments: dict[str, Any] | None = None
    findings: list[ScanFinding] = field(default_factory=list)
    audit_id: int | None = None
    curr_hash: str | None = None
    approval_id: int | None = None
    latency_ms: float = 0.0
    risk_score: int = 0
    detection_layer: str = "deterministic"
    risk_breakdown: dict[str, Any] = field(default_factory=dict)
    redacted_output: str | None = None
    sql_is_read: bool | None = None
    sql_tables: tuple[tuple[str, str], ...] | None = None


def is_killed(db: Session) -> bool:
    """Return True when the global kill switch is engaged in system_state."""
    row = db.get(SystemState, KILL_SWITCH_KEY)
    return row is not None and row.value.strip().lower() == "true"


def set_killed(db: Session, killed: bool) -> bool:
    """Persist the global kill switch state safely under concurrent callers."""
    val = "true" if killed else "false"
    row = db.get(SystemState, KILL_SWITCH_KEY)
    if row is not None:
        row.value = val
        db.commit()
        return bool(killed)
    try:
        db.add(SystemState(key=KILL_SWITCH_KEY, value=val))
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.get(SystemState, KILL_SWITCH_KEY)
        if existing is None:
            raise
        existing.value = val
        db.commit()
    return bool(killed)


# ═══════════════════════════════════════════════════════════════════════════
# Policy, Text Collectors & Audit Helpers
# ═══════════════════════════════════════════════════════════════════════════

_MAX_COLLECT_DEPTH = 6
_MAX_COLLECT_STRINGS = 200


def collect_text_fields(arguments: dict[str, Any]) -> list[tuple[str, str]]:
    """Recursively extract string values from tool arguments so Gate 2 can regex-scan them."""
    texts: list[tuple[str, str]] = []

    def _walk(node: Any, path: str, depth: int) -> None:
        if len(texts) >= _MAX_COLLECT_STRINGS or depth > _MAX_COLLECT_DEPTH:
            return
        if isinstance(node, str):
            texts.append((path, node))
        elif isinstance(node, dict):
            for key, val in node.items():
                if len(texts) >= _MAX_COLLECT_STRINGS:
                    return
                _walk(val, f"{path}.{key}", depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                if len(texts) >= _MAX_COLLECT_STRINGS:
                    return
                _walk(item, f"{path}[{idx}]", depth + 1)

    _walk(arguments, "arguments", 0)
    return texts


def collect_non_sql_texts(
    policy: PolicyConfig,
    tool_name: str,
    input_text: str | None,
    arguments: dict[str, Any],
) -> list[str]:
    """Recursively collect input_text and non-SQL string arguments for PII/ML scanning."""
    texts: list[str] = []
    if input_text and input_text.strip():
        texts.append(input_text)

    sql_keys = {"sql", "query", "statement"}
    rule = policy.tools.rules.get(tool_name.strip())
    if rule and "sql_firewall" in rule.validators:
        if rule.sql_argument:
            sql_keys.add(rule.sql_argument)
        sql_keys.update(rule.sql_arguments)

    def _walk(node: Any, depth: int) -> None:
        if len(texts) >= _MAX_COLLECT_STRINGS or depth > _MAX_COLLECT_DEPTH:
            return
        if isinstance(node, str):
            if node.strip():
                texts.append(node)
        elif isinstance(node, dict):
            for val in node.values():
                if len(texts) >= _MAX_COLLECT_STRINGS:
                    return
                _walk(val, depth + 1)
        elif isinstance(node, list):
            for item in node:
                if len(texts) >= _MAX_COLLECT_STRINGS:
                    return
                _walk(item, depth + 1)

    for key, val in arguments.items():
        if key in sql_keys:
            continue
        _walk(val, 1)
    return texts


def _check_tool_and_sql_with_meta(
    policy: PolicyConfig,
    tool_name: str,
    arguments: dict[str, Any],
) -> tuple[bool, str, str, dict[str, Any] | None, bool | None, tuple[tuple[str, str], ...] | None]:
    """Enforce banseki.yaml tool rules and the sqlglot SQL AST firewall, returning parsed metadata."""
    tool = tool_name.strip()
    if not tool:
        return False, "TOOL_MISSING_NAME", "Tool name is required", None, None, None

    rule = policy.tools.rules.get(tool)
    if rule is None:
        if policy.tools.default_action == "deny":
            return False, "TOOL_DENIED_DEFAULT", f"Tool '{tool}' blocked by policy", None, None, None
        if policy.tools.default_action == "require_approval":
            return False, "TOOL_REQUIRE_APPROVAL", f"Tool '{tool}' requires approval", None, None, None
        return True, "NONE", "Allowed", None, None, None

    if rule.action == "deny":
        return False, f"TOOL_DENIED_{tool.upper()}", f"Tool '{tool}' is denied by policy", None, None, None
    if rule.action == "require_approval":
        return False, "TOOL_REQUIRE_APPROVAL", f"Tool '{tool}' requires approval", None, None, None

    sanitized: dict[str, Any] | None = None
    sql_is_read: bool | None = None
    sql_tables: tuple[tuple[str, str], ...] | None = None
    if "sql_firewall" in rule.validators:
        sql_keys = (rule.sql_argument,) if rule.sql_argument else tuple(rule.sql_arguments)
        arg_key = next((k for k in sql_keys if isinstance(arguments.get(k), str)), None)
        if arg_key is None:
            return False, "SQL_MISSING_ARGUMENT", f"Expected SQL string in {list(sql_keys)}", None, None, None

        sql_res = validate_sql(arguments[arg_key], policy.sql_firewall)
        if not sql_res.allowed:
            return False, sql_res.rule or "SQL_BLOCKED", sql_res.reason, None, None, None

        sanitized = dict(arguments)
        sanitized[arg_key] = sql_res.normalized_sql or arguments[arg_key]
        if policy.sql_firewall.enabled:
            sql_is_read = sql_res.is_read
            sql_tables = sql_res.referenced_tables

    return True, "NONE", "Allowed", sanitized, sql_is_read, sql_tables


def check_tool_and_sql(
    policy: PolicyConfig,
    tool_name: str,
    arguments: dict[str, Any],
) -> tuple[bool, str, str, dict[str, Any] | None]:
    """Enforce banseki.yaml tool rules and the sqlglot SQL AST firewall."""
    allowed, rule, reason, sanitized, _is_read, _tables = _check_tool_and_sql_with_meta(
        policy, tool_name, arguments,
    )
    return allowed, rule, reason, sanitized


def record_verdict_audit(db: Session, req: ToolCallInput, verdict: GuardVerdict) -> GuardVerdict:
    """Append one SHA-256 hash-chained row to audit_logs and link any pending ApprovalRequest."""
    sql_source = verdict.sanitized_arguments if verdict.sanitized_arguments is not None else req.arguments
    entry = append_audit_log(
        db,
        user_prompt=req.input_text or "",
        generated_sql=extract_sql(sql_source),
        decision=verdict.decision,
        rule_triggered=verdict.rule_triggered,
        protocol=req.protocol,
        tool_name=req.tool_name,
        actor=req.actor,
        request_payload=json.dumps(req.arguments, sort_keys=True, default=str),
        latency_ms=verdict.latency_ms,
        risk_score=verdict.risk_score,
        detection_layer=verdict.detection_layer,
        risk_breakdown=json.dumps(verdict.risk_breakdown, sort_keys=True, default=str),
    )
    if verdict.approval_id is not None:
        approval = db.get(ApprovalRequest, verdict.approval_id)
        if approval is not None and approval.audit_id is None:
            approval.audit_id = entry.id
            db.commit()
    return replace(verdict, audit_id=entry.id, curr_hash=entry.curr_hash)


def _finalize(
    db: Session,
    req: ToolCallInput,
    verdict: GuardVerdict,
    started: float,
    record_audit: bool,
) -> GuardVerdict:
    verdict = replace(verdict, latency_ms=round((time.perf_counter() - started) * 1000.0, 4))
    return record_verdict_audit(db, req, verdict) if record_audit else verdict


# ═══════════════════════════════════════════════════════════════════════════
# Gate 4: Noisy-OR Hybrid Risk Engine (ML + Threat Memory + PII)
# ═══════════════════════════════════════════════════════════════════════════

def _maybe_auto_learn_threat(
    db: Session,
    policy: PolicyConfig,
    *,
    input_text: str | None,
    actor: str | None,
    rule: str,
    embedding: list[float] | None = None,
) -> None:
    ai_cfg = policy.ai_firewall
    if not (ai_cfg.enabled and ai_cfg.threat_memory_enabled and ai_cfg.threat_memory_auto_learn):
        return
    if not (input_text and input_text.strip()) or rule != "AI_PROMPT_INJECTION":
        return
    try:
        remember_threat(
            db, input_text, embedding=embedding, source="auto_block",
            rule_triggered=rule, actor=actor, label="threat",
        )
    except Exception as exc:  # pragma: no cover - best-effort
        logger.warning("Threat memory auto-learn failed for rule=%s: %s", rule, exc)
        db.rollback()


def _evaluate_hybrid_risk_with_embedding(
    db: Session,
    policy: PolicyConfig,
    req: ToolCallInput,
    *,
    precomputed_norm: NormalizationResult | None = None,
) -> tuple[int, dict[str, Any], list[ScanFinding], str, str, list[float] | None]:
    """Run Gate 4 and fuse signals with Noisy-OR: 1 - (1-ml)(1-pii)(1-memory)."""
    ai_cfg = policy.ai_firewall
    ml_risk = 0.0
    ml_score = 0.0
    ml_combined = 0.0
    ml_tier = "disabled"
    query_embedding: list[float] | None = None

    norm = precomputed_norm or (
        normalize_for_security(req.input_text) if req.input_text and req.input_text.strip() else None
    )
    obfuscation_flags = list(norm.obfuscation_flags) if norm is not None else []

    # 4a. Scan inbound input_text (both raw and de-obfuscated when obfuscation flags fired).
    if ai_cfg.ml_enabled and norm is not None and req.input_text:
        orig_res = scan_prompt_ml(req.input_text)
        ml_score = round(float(orig_res.score), 4)
        ml_combined = round(float(orig_res.combined_score), 4)
        ml_tier = str(orig_res.tier_triggered)
        ml_risk = float(orig_res.combined_score)
        query_embedding = orig_res.embedding

        if obfuscation_flags and norm.normalized != req.input_text:
            norm_res = scan_prompt_ml(norm.normalized)
            n_risk = float(norm_res.combined_score)
            if n_risk > ml_risk or (n_risk == ml_risk and round(n_risk, 4) > ml_combined):
                ml_score = round(float(norm_res.score), 4)
                ml_combined = round(n_risk, 4)
                ml_tier = str(norm_res.tier_triggered)
                ml_risk = n_risk
                query_embedding = norm_res.embedding
            elif query_embedding is None and norm_res.embedding is not None:
                query_embedding = norm_res.embedding

    # 4b. Scan non-SQL prose arguments (e.g., send_email.body) to catch hidden injections.
    arg_norm: NormalizationResult | None = None
    ml_source = "input_text"
    if ai_cfg.ml_enabled and req.arguments:
        filtered_args = {k: v for k, v in req.arguments.items() if k.strip().lower() not in _NON_PROSE_ARG_KEYS}
        arg_texts = collect_non_sql_texts(policy, req.tool_name, None, filtered_args)
        if arg_texts:
            joined_args = "\n".join(arg_texts)
            arg_norm = normalize_for_security(joined_args)
            for flag in arg_norm.obfuscation_flags:
                if flag not in obfuscation_flags:
                    obfuscation_flags.append(flag)

            arg_res = scan_prompt_ml(joined_args)
            a_score = round(float(arg_res.score), 4)
            a_combined = round(float(arg_res.combined_score), 4)
            a_tier = str(arg_res.tier_triggered)
            a_risk = float(arg_res.combined_score)
            a_emb = arg_res.embedding
            if arg_norm.obfuscation_flags and arg_norm.normalized != joined_args:
                arg_norm_res = scan_prompt_ml(arg_norm.normalized)
                an_risk = float(arg_norm_res.combined_score)
                if an_risk > a_risk or (an_risk == a_risk and round(an_risk, 4) > a_combined):
                    a_score = round(float(arg_norm_res.score), 4)
                    a_combined = round(an_risk, 4)
                    a_tier = str(arg_norm_res.tier_triggered)
                    a_risk = an_risk
                    a_emb = arg_norm_res.embedding
                elif a_emb is None and arg_norm_res.embedding is not None:
                    a_emb = arg_norm_res.embedding

            if a_risk > ml_risk or (a_risk == ml_risk and a_combined > ml_combined):
                ml_score, ml_combined, ml_tier, ml_risk = a_score, a_combined, a_tier, a_risk
                ml_source = "arguments"
                if a_emb is not None:
                    query_embedding = a_emb
            elif query_embedding is None and a_emb is not None:
                query_embedding = a_emb

    # 4c. Bidirectional NumPy memory: recall paraphrased threats & damp repeat benign FPs.
    memory_norm = norm if norm is not None else arg_norm
    memory_risk = 0.0
    memory_match = None
    benign_similarity: float | None = None
    benign_damped = False
    if ai_cfg.threat_memory_enabled and memory_norm is not None and has_threat_memory(db):
        if query_embedding is None:
            onnx_emb = embed_text_local(memory_norm.normalized)
            if onnx_emb is not None:
                query_embedding = onnx_emb
        if query_embedding is not None:
            sim_threat = 0.0
            threat_hits = search_similar_threats(db, query_embedding, limit=1, min_similarity=0.0, label="threat")
            if threat_hits:
                top_threat = threat_hits[0]
                sim_threat = top_threat.similarity
                if top_threat.similarity >= ai_cfg.threat_memory_threshold:
                    memory_match = increment_threat_hit(db, top_threat)
                    sim_threat = memory_match.similarity
                    if memory_match.source in {"hitl_denied", "manual"}:
                        memory_risk = 0.92
                    else:
                        thr = ai_cfg.threat_memory_threshold
                        memory_risk = round(
                            min(0.95, 0.82 + 0.13 * (memory_match.similarity - thr) / max(1e-6, 1.0 - thr)),
                            4,
                        )

            benign_matches = search_similar_threats(db, query_embedding, limit=1, min_similarity=0.0, label="benign")
            if benign_matches:
                benign_similarity = benign_matches[0].similarity
                if benign_similarity >= _BENIGN_SIM_THRESHOLD and benign_similarity > sim_threat + _BENIGN_MARGIN:
                    ml_risk = round(ml_risk * _BENIGN_DAMP_FACTOR, 4)
                    ml_combined = round(ml_risk, 4)
                    benign_damped = True

    # 4d. Checksum-validated PII scan across non-SQL text, normalized text & Base64-decoded payloads.
    pii_risk = 0.0
    pii_entities: list[str] = []
    if ai_cfg.pii_ner_enabled:
        pii_texts = collect_non_sql_texts(policy, req.tool_name, req.input_text, req.arguments)
        if norm is not None:
            if norm.obfuscation_flags and norm.normalized != req.input_text:
                pii_texts.append(norm.normalized)
            if norm.decoded_payloads:
                pii_texts.extend(norm.decoded_payloads)
        if arg_norm is not None:
            if arg_norm.obfuscation_flags and arg_norm.normalized != arg_norm.original:
                pii_texts.append(arg_norm.normalized)
            if arg_norm.decoded_payloads:
                pii_texts.extend(arg_norm.decoded_payloads)
        if pii_texts:
            pii_res = scan_pii("\n".join(pii_texts))
            pii_risk = pii_res.risk_score
            pii_entities = sorted({m.entity_type for m in pii_res.matches})

    # 4e. Noisy-OR fusion so any single high-confidence signal dominates cleanly.
    composite = 1.0 - (1.0 - ml_risk) * (1.0 - pii_risk) * (1.0 - memory_risk)
    risk_score = min(100, round(composite * 100))

    risk_breakdown: dict[str, Any] = {
        "ml_score": ml_score,
        "ml_combined": ml_combined,
        "ml_tier": ml_tier,
        "ml_source": ml_source,
        "ml_model": get_active_onnx_model_id(),
        "threat_memory_risk": round(memory_risk, 4),
        "threat_memory_similarity": memory_match.similarity if memory_match is not None else None,
        "threat_memory_id": memory_match.threat_id if memory_match is not None else None,
        "threat_memory_source": memory_match.source if memory_match is not None else None,
        "benign_memory_similarity": benign_similarity,
        "benign_memory_damped": benign_damped,
        "pii_risk": round(pii_risk, 4),
        "pii_entities": pii_entities,
        "sql_risk": 0.0,
        "obfuscation_flags": obfuscation_flags,
    }
    if obfuscation_flags:
        preview_source = (
            norm.normalized
            if norm is not None and norm.obfuscation_flags
            else (arg_norm.normalized if arg_norm is not None and arg_norm.obfuscation_flags else "")
        )
        if preview_source:
            risk_breakdown["normalized_preview"] = preview_source[:240]

    findings: list[ScanFinding] = []
    if memory_match is not None and memory_risk > 0 and memory_risk >= ml_risk and memory_risk >= pii_risk:
        block_rule = "AI_THREAT_MEMORY_MATCH"
        reason = (
            f"Semantic match to threat #{memory_match.threat_id} "
            f"({memory_match.source}, {memory_match.similarity * 100:.1f}% similarity)"
        )
        findings.append(ScanFinding("threat_memory", block_rule, "high", reason, field="input_text"))
    elif pii_risk >= ml_risk and pii_risk > 0:
        block_rule = "AI_PII_HIGH_RISK"
        reason = f"High-risk PII detected by PII scanner ({', '.join(pii_entities) or 'PII'})"
        findings.append(ScanFinding("pii_scanner", block_rule, "high", reason, field="input_text"))
    elif risk_score > 0:
        block_rule = "AI_PROMPT_INJECTION"
        reason = f"Prompt injection risk detected by local ONNX classifier (score={risk_score}/100)"
        findings.append(ScanFinding("hybrid_ml", block_rule, "high", reason, field="input_text"))
    else:
        block_rule = "NONE"
        reason = ""

    return risk_score, risk_breakdown, findings, block_rule, reason, query_embedding


def evaluate_hybrid_risk(
    db: Session,
    policy: PolicyConfig,
    req: ToolCallInput,
) -> tuple[int, dict[str, Any], list[ScanFinding], str, str]:
    """Public Gate 4 helper returning (score, breakdown, findings, rule, reason)."""
    score, breakdown, findings, rule, reason, _emb = _evaluate_hybrid_risk_with_embedding(db, policy, req)
    return score, breakdown, findings, rule, reason


# ═══════════════════════════════════════════════════════════════════════════
# Inbound 5-Gate Firewall Orchestrator (agent -> tool)
# ═══════════════════════════════════════════════════════════════════════════

def evaluate_request(
    db: Session,
    policy: PolicyConfig,
    req: ToolCallInput,
    *,
    record_audit: bool = True,
    record_taint: bool = True,
) -> GuardVerdict:
    """Run all 5 inbound security gates sequentially and return a GuardVerdict."""
    started = time.perf_counter()

    # Gate 1: Global Kill Switch
    if is_killed(db):
        finding = ScanFinding("kill_switch", "KILL_SWITCH_ACTIVE", "critical", "Global kill switch is active")
        return _finalize(
            db, req,
            GuardVerdict("BLOCKED", "KILL_SWITCH_ACTIVE", finding.message, findings=[finding], risk_score=100, detection_layer="kill_switch"),
            started, record_audit,
        )

    # Gate 1b: Per-Session Loop & Rate-Limit Circuit Breaker (ASI08 / ASI10)
    rl_ok, rl_rule, rl_reason, rl_risk = _check_and_record_rate_limit(db.get_bind(), policy, req)
    if not rl_ok:
        finding = ScanFinding("rate_limit", rl_rule, "high", rl_reason)
        return _finalize(
            db, req,
            GuardVerdict(
                "BLOCKED", rl_rule, rl_reason,
                findings=[finding], risk_score=rl_risk, detection_layer="rate_limit",
            ),
            started, record_audit,
        )

    # Gate 2: 5-Stage Normalizer + Deterministic Secret/PII Regex
    targets = ([("input_text", req.input_text)] if req.input_text else []) + collect_text_fields(req.arguments)
    findings: list[ScanFinding] = []
    seen_hits: set[tuple[str, str | None]] = set()
    input_norm: NormalizationResult | None = None
    gate2_obf_flags: list[str] = []
    gate2_norm_preview: str | None = None

    for field_name, val in targets:
        for hit in scan_input_text(val, policy.scanners, field=field_name):
            key = (hit.rule_id, hit.field)
            if key not in seen_hits:
                seen_hits.add(key)
                findings.append(hit)

        norm_res = normalize_for_security(val)
        if field_name == "input_text" and val.strip():
            input_norm = norm_res

        if norm_res.obfuscation_flags:
            for flag in norm_res.obfuscation_flags:
                if flag not in gate2_obf_flags:
                    gate2_obf_flags.append(flag)
            if gate2_norm_preview is None and norm_res.normalized:
                gate2_norm_preview = norm_res.normalized[:240]

        if norm_res.normalized != val:
            for hit in scan_input_text(norm_res.normalized, policy.scanners, field=field_name):
                key = (hit.rule_id, hit.field)
                if key not in seen_hits:
                    seen_hits.add(key)
                    findings.append(hit)

    if findings:
        gate2_breakdown: dict[str, Any] = {}
        if gate2_obf_flags:
            gate2_breakdown["obfuscation_flags"] = gate2_obf_flags
            if gate2_norm_preview is not None:
                gate2_breakdown["normalized_preview"] = gate2_norm_preview
        return _finalize(
            db, req,
            GuardVerdict(
                "BLOCKED", findings[0].rule_id, findings[0].message,
                findings=findings, risk_score=100,
                detection_layer="deterministic_regex",
                risk_breakdown=gate2_breakdown,
            ),
            started, record_audit,
        )

    # Gate 3: Single-Use SHA-256 Human Approval (HITL) Replay
    if req.approval_id is not None:
        ok, msg = consume_approved_request(db, approval_id=req.approval_id, tool_name=req.tool_name, arguments=req.arguments)
        if ok:
            if record_taint:
                record_call_taint(db.get_bind(), policy, req, sanitized_arguments=dict(req.arguments))
            return _finalize(
                db, req,
                GuardVerdict("ALLOWED", "HITL_GRANT_CONSUMED", msg, sanitized_arguments=dict(req.arguments), approval_id=req.approval_id, risk_score=0, detection_layer="hitl_grant"),
                started, record_audit,
            )
        finding = ScanFinding("approvals", "HITL_INVALID_APPROVAL", "high", msg)
        return _finalize(
            db, req,
            GuardVerdict("BLOCKED", "HITL_INVALID_APPROVAL", msg, findings=[finding], approval_id=req.approval_id, risk_score=100, detection_layer="hitl_grant"),
            started, record_audit,
        )

    # Gate 4: Hybrid ML Cascade + Bidirectional Memory + PII (Noisy-OR)
    risk_score = 0
    risk_breakdown: dict[str, Any] = {}
    ai_reason = ""
    query_embedding: list[float] | None = None

    if policy.ai_firewall.enabled:
        risk_score, risk_breakdown, ai_findings, block_rule, ai_reason, query_embedding = (
            _evaluate_hybrid_risk_with_embedding(db, policy, req, precomputed_norm=input_norm)
        )
        if risk_score >= policy.ai_firewall.high_risk_threshold:
            if not (block_rule == "AI_PROMPT_INJECTION" and risk_breakdown.get("ml_source") == "arguments"):
                _maybe_auto_learn_threat(
                    db, policy, input_text=req.input_text, actor=req.actor,
                    rule=block_rule, embedding=query_embedding,
                )
            return _finalize(
                db, req,
                GuardVerdict("BLOCKED", block_rule, ai_reason, findings=ai_findings, risk_score=risk_score, detection_layer="hybrid_ai", risk_breakdown=risk_breakdown),
                started, record_audit,
            )

    # Gate 5: Stateful Rule-of-Two Taint Check + Tool Policy + sqlglot SQL AST Firewall + HITL Queue
    taint_cfg = policy.session_taint
    session_key = (req.session_id or req.actor or "").strip()
    tool_rule = policy.tools.rules.get(req.tool_name.strip())
    if taint_cfg.enabled and session_key and tool_rule is not None and tool_rule.external_egress:
        state = get_session_taint(db.get_bind(), session_key, taint_cfg.ttl_seconds)
        if state is not None and state.reads_private and state.reads_untrusted:
            taint_reason = (
                f"Rule-of-Two violation for session '{session_key}': "
                "external egress blocked after reading both private and untrusted data"
            )
            taint_breakdown = {
                **risk_breakdown,
                "session_taint": {
                    "session_key": session_key,
                    "reads_private": True,
                    "reads_untrusted": True,
                    "sources": list(state.sources),
                },
            }
            if taint_cfg.action == "require_approval" and policy.approvals.enabled:
                final_risk = max(risk_score, 80)
                pending = create_pending_approval(
                    db, protocol=req.protocol, tool_name=req.tool_name, actor=req.actor,
                    input_text=req.input_text, arguments=req.arguments,
                    rule_triggered="RULE_OF_TWO_TAINT_BLOCK", reason=taint_reason,
                    risk_score=final_risk,
                    risk_breakdown=json.dumps(taint_breakdown, sort_keys=True, default=str),
                    ttl_seconds=policy.approvals.ttl_seconds,
                )
                return _finalize(
                    db, req,
                    GuardVerdict("REQUIRE_APPROVAL", "RULE_OF_TWO_TAINT_BLOCK", taint_reason, approval_id=pending.id, risk_score=final_risk, detection_layer="session_taint", risk_breakdown=taint_breakdown),
                    started, record_audit,
                )
            finding = ScanFinding("session_taint", "RULE_OF_TWO_TAINT_BLOCK", "high", taint_reason)
            final_risk = max(risk_score, 95)
            return _finalize(
                db, req,
                GuardVerdict("BLOCKED", "RULE_OF_TWO_TAINT_BLOCK", taint_reason, findings=[finding], risk_score=final_risk, detection_layer="session_taint", risk_breakdown=taint_breakdown),
                started, record_audit,
            )

    allowed, rule, reason, sanitized, sql_is_read, sql_tables = _check_tool_and_sql_with_meta(
        policy, req.tool_name, req.arguments,
    )
    if not allowed:
        layer = "sql_ast" if rule.startswith("SQL_") else "tool_policy"
        intercept_rules = {r.strip().upper() for r in policy.approvals.intercept_rules}
        if policy.approvals.enabled and rule.upper() in intercept_rules:
            final_risk = max(risk_score, 55)
            updated_breakdown = {**risk_breakdown, "sql_risk": 0.55 if layer == "sql_ast" else risk_breakdown.get("sql_risk", 0.0)}
            pending = create_pending_approval(
                db, protocol=req.protocol, tool_name=req.tool_name, actor=req.actor,
                input_text=req.input_text, arguments=req.arguments, rule_triggered=rule, reason=reason,
                risk_score=final_risk, risk_breakdown=json.dumps(updated_breakdown, sort_keys=True, default=str),
                ttl_seconds=policy.approvals.ttl_seconds,
            )
            return _finalize(
                db, req,
                GuardVerdict("REQUIRE_APPROVAL", rule, reason, approval_id=pending.id, risk_score=final_risk, detection_layer=layer, risk_breakdown=updated_breakdown),
                started, record_audit,
            )
        finding = ScanFinding("firewall", rule, "high", reason)
        final_risk = max(risk_score, 95)
        updated_breakdown = {**risk_breakdown, "sql_risk": 0.95 if layer == "sql_ast" else risk_breakdown.get("sql_risk", 0.0)}
        return _finalize(
            db, req,
            GuardVerdict("BLOCKED", rule, reason, findings=[finding], risk_score=final_risk, detection_layer=layer, risk_breakdown=updated_breakdown),
            started, record_audit,
        )

    if policy.ai_firewall.enabled and risk_score >= policy.ai_firewall.medium_risk_threshold and policy.approvals.enabled:
        hitl_reason = f"Medium hybrid AI risk ({risk_score}/100): {ai_reason}"
        pending = create_pending_approval(
            db, protocol=req.protocol, tool_name=req.tool_name, actor=req.actor,
            input_text=req.input_text, arguments=sanitized if sanitized is not None else req.arguments,
            rule_triggered="AI_RISK_REQUIRE_APPROVAL", reason=hitl_reason,
            risk_score=risk_score, risk_breakdown=json.dumps(risk_breakdown, sort_keys=True, default=str),
            ttl_seconds=policy.approvals.ttl_seconds,
        )
        return _finalize(
            db, req,
            GuardVerdict("REQUIRE_APPROVAL", "AI_RISK_REQUIRE_APPROVAL", hitl_reason, approval_id=pending.id, risk_score=risk_score, detection_layer="hybrid_ai", risk_breakdown=risk_breakdown),
            started, record_audit,
        )

    if record_taint:
        record_call_taint(
            db.get_bind(), policy, req,
            sanitized_arguments=sanitized,
            referenced_tables=sql_tables,
        )
    layer = "hybrid_ai" if policy.ai_firewall.enabled else "deterministic"
    return _finalize(
        db, req,
        GuardVerdict(
            "ALLOWED", "NONE", "Allowed",
            sanitized_arguments=sanitized,
            risk_score=risk_score,
            detection_layer=layer,
            risk_breakdown=risk_breakdown,
            sql_is_read=sql_is_read,
            sql_tables=sql_tables,
        ),
        started, record_audit,
    )


# ═══════════════════════════════════════════════════════════════════════════
# Outbound DLP & Indirect Prompt Injection Guard (tool -> agent)
# ═══════════════════════════════════════════════════════════════════════════

def scan_outbound_output(
    db: Session,
    policy: PolicyConfig,
    output_text: str,
    *,
    req: ToolCallInput | None = None,
    record_audit: bool = True,
) -> GuardVerdict:
    """Scan outbound tool output for secrets, PII leaks (block/redact), and indirect injection."""
    started = time.perf_counter()
    audit_req = req or ToolCallInput(tool_name="output_scan")

    # Step 1: Kill Switch
    if is_killed(db):
        finding = ScanFinding("kill_switch", "KILL_SWITCH_ACTIVE", "critical", "Global kill switch is active", field="output")
        return _finalize(
            db, audit_req,
            GuardVerdict("BLOCKED", "KILL_SWITCH_ACTIVE", finding.message, findings=[finding], risk_score=100, detection_layer="kill_switch"),
            started, record_audit,
        )

    ai_cfg = policy.ai_firewall
    norm_out = normalize_for_security(output_text) if output_text.strip() else None

    # Step 2: Deterministic Secret/PII regex rules (raw + normalized/decoded payloads)
    scanner_cfg = policy.scanners
    if ai_cfg.enabled and ai_cfg.outbound_dlp_mode == "redact" and ai_cfg.pii_ner_enabled:
        disabled_existing = list(scanner_cfg.disabled_rules)
        if "PII_SSN" not in {r.strip().upper() for r in disabled_existing}:
            disabled_existing.append("PII_SSN")
        scanner_cfg = scanner_cfg.model_copy(update={"disabled_rules": disabled_existing})

    findings: list[ScanFinding] = []
    seen_hits: set[tuple[str, str | None]] = set()
    for hit in scan_output_text(output_text, scanner_cfg):
        key = (hit.rule_id, hit.field)
        if key not in seen_hits:
            seen_hits.add(key)
            findings.append(hit)
    if norm_out is not None and norm_out.normalized != output_text:
        for hit in scan_output_text(norm_out.normalized, scanner_cfg):
            key = (hit.rule_id, hit.field)
            if key not in seen_hits:
                seen_hits.add(key)
                findings.append(hit)
    if findings:
        return _finalize(
            db, audit_req,
            GuardVerdict("BLOCKED", findings[0].rule_id, findings[0].message, findings=findings, risk_score=100, detection_layer="deterministic_regex"),
            started, record_audit,
        )

    pii_breakdown: dict[str, Any] = {}
    effective_text = output_text
    redacted_output: str | None = None
    rule_out = "NONE"
    reason_out = "Allowed"
    pii_risk_score = 0.0

    # Step 3: Checksum-validated PII scanner (redact or block across raw, normalized & decoded payloads)
    if ai_cfg.enabled and ai_cfg.pii_ner_enabled and output_text.strip():
        raw_pii_res = scan_pii(output_text)
        extra_pii_parts: list[str] = []
        if norm_out is not None:
            if norm_out.obfuscation_flags and norm_out.normalized != output_text:
                extra_pii_parts.append(norm_out.normalized)
            if norm_out.decoded_payloads:
                extra_pii_parts.extend(norm_out.decoded_payloads)
        extra_pii_res = scan_pii("\n".join(extra_pii_parts)) if extra_pii_parts else None
        all_matches = list(raw_pii_res.matches) + (list(extra_pii_res.matches) if extra_pii_res else [])
        all_high_hits = list(raw_pii_res.high_risk_hits) + (list(extra_pii_res.high_risk_hits) if extra_pii_res else [])
        pii_risk_score = max(raw_pii_res.risk_score, extra_pii_res.risk_score if extra_pii_res else 0.0)
        pii_breakdown = {
            "pii_risk": round(pii_risk_score, 4),
            "pii_entities": sorted({m.entity_type for m in all_matches}),
        }
        if all_high_hits:
            hit_types = sorted({m.entity_type for m in all_high_hits})
            has_unredactable_hit = bool(
                extra_pii_res
                and extra_pii_res.high_risk_hits
                and (not raw_pii_res.high_risk_hits or len(extra_pii_res.high_risk_hits) > len(raw_pii_res.high_risk_hits))
            )
            if ai_cfg.outbound_dlp_mode == "redact" and not has_unredactable_hit:
                masked_text = redact_matches(output_text, raw_pii_res.matches)
                effective_text = masked_text
                redacted_output = masked_text
                rule_out = "AI_OUTPUT_PII_REDACTED"
                reason_out = f"Redacted high-risk PII in outbound output ({', '.join(hit_types)})"
                pii_breakdown["redacted"] = True
            else:
                msg = f"High-risk PII leak detected in outbound output ({', '.join(hit_types)})"
                finding = ScanFinding("pii_scanner", "AI_OUTPUT_PII_LEAK", "high", msg, field="output")
                return _finalize(
                    db, audit_req,
                    GuardVerdict("BLOCKED", "AI_OUTPUT_PII_LEAK", msg, findings=[finding], risk_score=95, detection_layer="pii_scanner", risk_breakdown=pii_breakdown),
                    started, record_audit,
                )

    # Step 4: Outbound Indirect Prompt Injection (IPI) ML scan
    if ai_cfg.enabled and ai_cfg.ml_enabled and effective_text.strip():
        eff_norm = norm_out if (effective_text == output_text and norm_out is not None) else normalize_for_security(effective_text)
        raw_ml = scan_prompt_ml(effective_text)
        out_ml_risk = float(raw_ml.combined_score)
        out_tier = raw_ml.tier_triggered

        if eff_norm.obfuscation_flags and eff_norm.normalized != effective_text:
            norm_ml = scan_prompt_ml(eff_norm.normalized)
            norm_risk = float(norm_ml.combined_score)
            if norm_risk > out_ml_risk:
                out_ml_risk = norm_risk
                out_tier = norm_ml.tier_triggered

        out_score = min(100, round(out_ml_risk * 100))
        pii_breakdown["outbound_ml_risk"] = round(out_ml_risk, 4)
        pii_breakdown["outbound_ml_tier"] = out_tier

        if out_score >= ai_cfg.high_risk_threshold:
            msg = f"Indirect prompt injection detected in outbound tool output (score={out_score}/100)"
            finding = ScanFinding("hybrid_ml", "MCP_OUTBOUND_INDIRECT_INJECTION", "high", msg, field="output")
            return _finalize(
                db, audit_req,
                GuardVerdict("BLOCKED", "MCP_OUTBOUND_INDIRECT_INJECTION", msg, findings=[finding], risk_score=out_score, detection_layer="hybrid_ai", risk_breakdown=pii_breakdown),
                started, record_audit,
            )

    out_risk_score = min(100, round(pii_risk_score * 100)) if rule_out == "AI_OUTPUT_PII_REDACTED" else 0
    return _finalize(
        db, audit_req,
        GuardVerdict(
            "ALLOWED", rule_out, reason_out, risk_score=out_risk_score,
            detection_layer="pii_scanner" if ai_cfg.pii_ner_enabled else "deterministic",
            risk_breakdown=pii_breakdown, redacted_output=redacted_output,
        ),
        started, record_audit,
    )
