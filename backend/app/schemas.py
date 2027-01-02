"""Pydantic request and response models for all FastAPI endpoints."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class _OrmSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class HealthzResponse(BaseModel):
    status: str
    service: str


class ReadyzResponse(BaseModel):
    status: str
    database: str
    policy_version: str | None = None
    detail: str | None = None


class EvaluateRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: dict[str, Any] = Field(default_factory=dict)
    protocol: str = Field(default="http", min_length=1, max_length=20)
    input_text: str | None = Field(default=None, max_length=16000)
    actor: str | None = Field(default=None, max_length=120)
    session_id: str | None = Field(default=None, max_length=120)
    approval_id: int | None = None


class ScanOutputRequest(BaseModel):
    output_text: str = Field(..., max_length=65536)
    tool_name: str = Field(default="output_scan", min_length=1, max_length=120)
    protocol: str = Field(default="http", min_length=1, max_length=20)
    actor: str | None = Field(default=None, max_length=120)


class ScanFindingResponse(BaseModel):
    scanner: str
    rule_id: str
    severity: str = "high"
    message: str = ""
    field: str | None = None


class GuardVerdictResponse(BaseModel):
    decision: str
    rule_triggered: str
    reason: str = ""
    sanitized_arguments: dict[str, Any] | None = None
    findings: list[ScanFindingResponse] = Field(default_factory=list)
    audit_id: int | None = None
    curr_hash: str | None = None
    approval_id: int | None = None
    latency_ms: float = 0.0
    risk_score: int = 0
    detection_layer: str = "deterministic"
    risk_breakdown: dict[str, Any] = Field(default_factory=dict)


class KillSwitchRequest(BaseModel):
    killed: bool


class StatusResponse(BaseModel):
    status: str
    killed: bool
    auth_required: bool = False
    database_backend: str = "postgresql"
    ml_model: str = "bguard"
    ml_device: str = "CPUExecutionProvider"


class StatsResponse(BaseModel):
    total_logs: int
    allowed: int
    blocked: int
    approved: int
    require_approval: int
    pending_approvals: int
    block_rate: float
    avg_latency_ms: float
    avg_risk_score: float = 0.0


class AuditLogEntry(_OrmSchema):
    id: int
    timestamp: datetime
    protocol: str
    tool_name: str
    actor: str | None
    user_prompt: str
    generated_sql: str
    request_payload: str
    decision: str
    rule_triggered: str
    risk_score: int = 0
    detection_layer: str = "deterministic"
    risk_breakdown: str = "{}"
    latency_ms: float
    prev_hash: str
    curr_hash: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    broken_id: int | None
    tampered_ids: list[int] = Field(default_factory=list)
    total_logs: int


class ApprovalDecisionRequest(BaseModel):
    note: str | None = Field(default=None, max_length=1000)


class ApprovalEntry(_OrmSchema):
    id: int
    status: str
    protocol: str
    tool_name: str
    actor: str | None
    user_prompt: str
    generated_sql: str
    request_payload: str
    request_fingerprint: str = ""
    rule_triggered: str
    reason: str
    risk_score: int = 0
    risk_breakdown: str = "{}"
    reviewer_note: str | None
    audit_id: int | None
    created_at: datetime
    expires_at: datetime | None = None
    decided_at: datetime | None
    consumed_at: datetime | None = None


class ExecuteApprovalResponse(BaseModel):
    approval: ApprovalEntry
    decision: str
    rule_triggered: str
    audit_id: int | None = None
    affected_rows: int = 0
    rows: list[dict[str, Any]] = Field(default_factory=list)
    sent_email: dict[str, Any] | None = None
    message: str


class SandboxResetResponse(BaseModel):
    reset: bool
    audit_logs_cleared: int
    approvals_cleared: int
    killed: bool
    chain_valid: bool


class PinnedToolEntry(_OrmSchema):
    id: int
    server_id: str
    tool_name: str
    schema_hash: str
    status: str
    reason: str
    risk_score: int
    created_at: datetime
    updated_at: datetime


class SandboxTableInfo(BaseModel):
    name: str
    row_count: int
    blocked_from_sql: bool = False
    description: str = ""


class SandboxTableRowsResponse(BaseModel):
    table_name: str
    blocked_from_sql: bool = False
    total_rows: int
    columns: list[str]
    rows: list[dict[str, Any]]


class ThreatMemoryItem(_OrmSchema):
    id: int
    prompt_text: str
    source: str
    rule_triggered: str
    label: str
    hit_count: int
    created_at: datetime
    last_matched_at: datetime | None = None


class OwaspControlEntry(BaseModel):
    id: str
    name: str
    status: Literal["enforced", "partial", "disabled"]
    controls: str


class PolicySummaryResponse(BaseModel):
    version: str
    default_tool_action: str
    tool_rules: dict[str, str]
    sql_dialect: str
    allowed_operations: list[str]
    allowed_tables: list[str]
    blocked_tables: list[str]
    blocked_functions: list[str]
    max_limit: int | None
    approvals_ttl_seconds: int | None
    intercept_rules: list[str]
    medium_risk_threshold: int
    high_risk_threshold: int
    outbound_dlp_mode: str
    threat_memory_enabled: bool
    threat_memory_threshold: float
    ml_model: str
    onnx_threads: int
    rate_limit_enabled: bool = True
    rate_limit_window_seconds: int = 60
    rate_limit_max_calls: int = 60
    rate_limit_max_identical: int = 6
    owasp_agentic_controls: list[OwaspControlEntry] = Field(default_factory=list)


class SimulateTamperResponse(BaseModel):
    tampered: bool
    audit_id: int
    message: str


class DashboardResponse(BaseModel):
    status: StatusResponse
    stats: StatsResponse
    logs: list[AuditLogEntry]
    approvals: list[ApprovalEntry]
    chain: AuditVerifyResponse | None = None


class AgentStatusResponse(BaseModel):
    configured: bool
    provider: str = "None"
    model: str


class AgentChatMessage(BaseModel):
    role: Literal["user", "model"]
    text: str = Field(..., min_length=1, max_length=8000)


class AgentChatRequest(BaseModel):
    messages: list[AgentChatMessage] = Field(..., min_length=1, max_length=40)
    session_id: str | None = Field(default=None, max_length=120)


class AgentToolEvent(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    decision: str
    rule_triggered: str
    reason: str = ""
    risk_score: int = 0
    detection_layer: str = "deterministic"
    approval_id: int | None = None
    audit_id: int | None = None
    latency_ms: float = 0.0
    risk_breakdown: dict[str, Any] = Field(default_factory=dict)


class AgentChatResponse(BaseModel):
    reply: str
    provider: str = "None"
    model: str
    tool_events: list[AgentToolEvent] = Field(default_factory=list)
