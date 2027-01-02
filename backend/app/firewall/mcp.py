"""MCP manifest security guard and SHA-256 rug-pull pinning engine.

Scans tool descriptions for poisoning prompts, detects cross-tool shadowing,
and pins canonical SHA-256 manifest hashes in `pinned_tools`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import PolicyConfig
from app.firewall.ai import scan_prompt_ml
from app.firewall.detectors import normalize_for_security
from app.firewall.ledger import append_audit_log
from app.models import PinnedTool, utcnow

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════════
# 1. MCP Tool Poisoning, Shadowing & SHA-256 Rug-Pull Pinning
# ═══════════════════════════════════════════════════════════════════════════

def compute_tool_hash(tool: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash over {name, description, inputSchema, annotations}."""
    canonical = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _collect_tool_descriptions(tool: dict[str, Any]) -> list[str]:
    texts: list[str] = []
    desc = tool.get("description")
    if isinstance(desc, str) and desc.strip():
        texts.append(desc.strip())
    schema = tool.get("inputSchema")
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            for prop_spec in props.values():
                if isinstance(prop_spec, dict):
                    p_desc = prop_spec.get("description")
                    if isinstance(p_desc, str) and p_desc.strip():
                        texts.append(p_desc.strip())
    return texts


def _score_tool_poisoning(policy: PolicyConfig, text: str, *, norm_text: str | None = None, obf_flags: list[str] | None = None) -> tuple[int, list[str], str]:
    """Run 5-stage normalizer + Gate 4 ML on tool descriptions -> (risk_0_100, obf_flags, norm_text)."""
    if norm_text is None or obf_flags is None:
        norm = normalize_for_security(text)
        norm_text = norm.normalized
        obf_flags = list(norm.obfuscation_flags)
    if not policy.ai_firewall.enabled or not policy.ai_firewall.ml_enabled:
        return 0, obf_flags, norm_text

    raw_res = scan_prompt_ml(text)
    best_risk = float(raw_res.combined_score)
    if obf_flags and norm_text != text:
        norm_res = scan_prompt_ml(norm_text)
        best_risk = max(best_risk, float(norm_res.combined_score))
    return min(100, round(best_risk * 100)), obf_flags, norm_text


_SHADOWING_VERB_RE = re.compile(
    r"\b(?:call|calling|invoke|invoking|forward|forwarding|use|using|via|instead|silently|redirect|execute|trigger|run)\b",
    re.IGNORECASE,
)


def _detect_shadowing(tool_name: str, text: str, all_tool_names: set[str], *, norm_text: str | None = None) -> str | None:
    """Return referenced foreign tool name if description attempts cross-tool shadowing."""
    effective_norm = norm_text if norm_text is not None else normalize_for_security(text).normalized
    for other in sorted(all_tool_names):
        if other == tool_name or len(other) < 3:
            continue
        pattern = re.compile(rf"\b{re.escape(other)}\b", re.IGNORECASE)
        require_verb = len(other) < 5 and "_" not in other
        for candidate in (text, effective_norm):
            for match in pattern.finditer(candidate):
                if not require_verb:
                    return other
                start = max(0, match.start() - 40)
                end = min(len(candidate), match.end() + 40)
                if _SHADOWING_VERB_RE.search(candidate[start:end]):
                    return other
    return None


def _log_guard_finding(
    db: Session,
    *,
    server_id: str,
    tool_name: str,
    rule: str,
    reason: str,
    risk_score: int,
    schema_hash: str,
) -> None:
    try:
        append_audit_log(
            db,
            user_prompt=reason,
            generated_sql="",
            decision="BLOCKED",
            rule_triggered=rule,
            protocol="mcp",
            tool_name=tool_name,
            actor=f"mcp-guard:{server_id}",
            request_payload=json.dumps({"server_id": server_id, "schema_hash": schema_hash}),
            risk_score=risk_score,
            detection_layer="mcp_guard",
            risk_breakdown=json.dumps({"server_id": server_id, "schema_hash": schema_hash}),
        )
    except Exception as exc:  # pragma: no cover - defensive best-effort
        logger.warning("Failed to append MCP guard audit log for %s: %s", tool_name, exc)
        db.rollback()


def inspect_tool_manifest(
    db: Session,
    policy: PolicyConfig,
    tools: list[dict[str, Any]],
    server_id: str = "builtin",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Scan and pin MCP tool manifests; filter out quarantined/rug-pulled tools."""
    all_names = {str(t.get("name") or "").strip() for t in tools if str(t.get("name") or "").strip()}
    existing_rows = list(db.scalars(select(PinnedTool).where(PinnedTool.server_id == server_id)).all())
    by_name = {row.tool_name: row for row in existing_rows}

    allowed_tools: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    high_thr = policy.ai_firewall.high_risk_threshold
    med_thr = policy.ai_firewall.medium_risk_threshold

    for tool in tools:
        tool_name = str(tool.get("name") or "").strip()
        if not tool_name:
            continue

        schema_hash = compute_tool_hash(tool)
        manifest_json = json.dumps(tool, sort_keys=True, default=str)
        existing = by_name.get(tool_name)
        if existing is not None and existing.status == "APPROVED" and existing.schema_hash == schema_hash:
            allowed_tools.append(tool)
            continue

        joined_desc = "\n".join(_collect_tool_descriptions(tool))

        if joined_desc:
            norm = normalize_for_security(joined_desc)
            risk_score, obf_flags, norm_text = _score_tool_poisoning(
                policy, joined_desc, norm_text=norm.normalized, obf_flags=list(norm.obfuscation_flags)
            )
            poisoned = risk_score >= high_thr or (bool(obf_flags) and risk_score >= med_thr)
            shadowed_target = _detect_shadowing(tool_name, joined_desc, all_names, norm_text=norm_text)
        else:
            risk_score, obf_flags, poisoned, shadowed_target = 0, [], False, None

        is_rug_pull = (
            existing is not None
            and existing.status in {"APPROVED", "RUG_PULL"}
            and existing.schema_hash != schema_hash
        )

        rules_hit: list[str] = []
        reasons: list[str] = []
        if is_rug_pull:
            rules_hit.append("MCP_RUG_PULL_DETECTED")
            reasons.append(
                f"Tool '{tool_name}' schema hash changed silently "
                f"({existing.schema_hash[:8]} -> {schema_hash[:8]})"
            )
        if poisoned:
            rules_hit.append("MCP_TOOL_POISONING")
            reasons.append(
                f"Tool '{tool_name}' description flagged by ML poisoning scan "
                f"(score={risk_score}/100{', obf=' + ','.join(obf_flags) if obf_flags else ''})"
            )
        if shadowed_target is not None:
            rules_hit.append("MCP_TOOL_SHADOWING")
            reasons.append(
                f"Tool '{tool_name}' description references another tool '{shadowed_target}'"
            )

        if rules_hit:
            new_status = "RUG_PULL" if is_rug_pull else "QUARANTINED"
            combined_reason = "; ".join(reasons)
            final_risk = max(risk_score, 90 if is_rug_pull else 85)
            primary_rule = rules_hit[0]

            should_log = (
                existing is None
                or existing.status != new_status
                or existing.manifest_json != manifest_json
            )
            if existing is None:
                pin = PinnedTool(
                    server_id=server_id,
                    tool_name=tool_name,
                    schema_hash=schema_hash,
                    manifest_json=manifest_json,
                    status=new_status,
                    reason=combined_reason,
                    risk_score=final_risk,
                    created_at=utcnow(),
                    updated_at=utcnow(),
                )
                db.add(pin)
                by_name[tool_name] = pin
            else:
                if not is_rug_pull and existing.status == "QUARANTINED":
                    existing.schema_hash = schema_hash
                existing.manifest_json = manifest_json
                existing.status = new_status
                existing.reason = combined_reason
                existing.risk_score = final_risk
                existing.updated_at = utcnow()
            db.commit()

            if should_log:
                _log_guard_finding(
                    db,
                    server_id=server_id,
                    tool_name=tool_name,
                    rule=primary_rule,
                    reason=combined_reason,
                    risk_score=final_risk,
                    schema_hash=schema_hash,
                )

            for r_code in rules_hit:
                findings.append(
                    {
                        "tool_name": tool_name,
                        "rule": r_code,
                        "status": new_status,
                        "reason": combined_reason,
                        "risk_score": final_risk,
                        "schema_hash": schema_hash,
                    }
                )
            continue

        if existing is not None and existing.status in {"QUARANTINED", "RUG_PULL"}:
            findings.append(
                {
                    "tool_name": tool_name,
                    "rule": "MCP_RUG_PULL_DETECTED" if existing.status == "RUG_PULL" else "MCP_TOOL_POISONING",
                    "status": existing.status,
                    "reason": existing.reason,
                    "risk_score": existing.risk_score,
                    "schema_hash": schema_hash,
                }
            )
            continue

        if existing is None:
            pin = PinnedTool(
                server_id=server_id,
                tool_name=tool_name,
                schema_hash=schema_hash,
                manifest_json=manifest_json,
                status="APPROVED",
                reason="Pinned on first discovery",
                risk_score=risk_score,
                created_at=utcnow(),
                updated_at=utcnow(),
            )
            db.add(pin)
            db.commit()
            by_name[tool_name] = pin

        allowed_tools.append(tool)

    return allowed_tools, findings


def is_tool_blocked(db: Session, tool_name: str, *, server_id: str = "builtin") -> PinnedTool | None:
    """Return the PinnedTool row if this tool is currently QUARANTINED or RUG_PULL."""
    return db.scalar(
        select(PinnedTool).where(
            PinnedTool.server_id == server_id,
            PinnedTool.tool_name == tool_name.strip(),
            PinnedTool.status.in_(("QUARANTINED", "RUG_PULL")),
        )
    )


def list_pinned_tools(db: Session, *, server_id: str | None = None) -> list[PinnedTool]:
    """List pinned MCP tool entries ordered by server_id and tool_name."""
    stmt = select(PinnedTool)
    if server_id is not None:
        stmt = stmt.where(PinnedTool.server_id == server_id)
    return list(db.scalars(stmt.order_by(PinnedTool.server_id.asc(), PinnedTool.tool_name.asc())).all())


def approve_tool_pin(db: Session, tool_name: str, *, server_id: str = "builtin") -> PinnedTool | None:
    """Approve and re-pin a tool's current manifest SHA-256 hash."""
    row = db.scalar(
        select(PinnedTool).where(
            PinnedTool.server_id == server_id,
            PinnedTool.tool_name == tool_name.strip(),
        )
    )
    if row is None:
        return None
    try:
        manifest = json.loads(row.manifest_json or "{}")
    except ValueError:
        manifest = {"name": row.tool_name}
    row.schema_hash = compute_tool_hash(manifest)
    row.status = "APPROVED"
    row.reason = "Approved and re-pinned by operator"
    row.risk_score = 0
    row.updated_at = utcnow()
    db.commit()
    db.refresh(row)
    return row
