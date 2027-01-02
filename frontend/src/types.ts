/*
 * types.ts — Shared TypeScript types matching Banseki's active backend schemas.
 */

export type Decision = "ALLOWED" | "BLOCKED" | "REQUIRE_APPROVAL" | (string & {});

export type ApprovalStatus = "PENDING" | "APPROVED" | "DENIED" | "CONSUMED" | (string & {});

export type RiskTone = "emerald" | "amber" | "crimson";

export type BadgeTone = RiskTone | "slate" | "blue";

export type TabId = "overview" | "agent" | "audit" | "approvals" | "sandbox";

export type ThemeMode = "light" | "dark";

export interface RiskBreakdown {
  ml_score?: number | null;
  ml_combined?: number | null;
  ml_tier?: string;
  ml_model?: string | null;
  threat_memory_risk?: number | null;
  threat_memory_similarity?: number | null;
  threat_memory_id?: number | null;
  threat_memory_source?: string | null;
  pii_risk?: number | null;
  pii_entities?: string[];
  obfuscation_flags?: string[];
  normalized_preview?: string;
  session_taint?: {
    session_key?: string;
    reads_private?: boolean;
    reads_untrusted?: boolean;
    sources?: string[];
  } | null;
  [key: string]: unknown;
}

export interface StatusData {
  status: string;
  killed: boolean;
  auth_required: boolean;
  database_backend?: string;
  ml_model?: string;
  ml_device?: string;
}

export interface StatsData {
  total_logs: number;
  allowed: number;
  blocked: number;
  approved: number;
  require_approval: number;
  pending_approvals: number;
  block_rate: number;
  avg_latency_ms: number;
  avg_risk_score: number;
}

export interface AuditLogEntry {
  id: number;
  timestamp: string;
  protocol: string;
  tool_name: string;
  actor: string | null;
  user_prompt: string;
  generated_sql: string;
  request_payload: string;
  decision: Decision;
  rule_triggered: string;
  risk_score: number;
  detection_layer: string;
  risk_breakdown: string;
  latency_ms: number;
  prev_hash: string;
  curr_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  broken_id: number | null;
  tampered_ids: number[];
  total_logs: number;
}

export interface ApprovalEntry {
  id: number;
  status: ApprovalStatus;
  protocol: string;
  tool_name: string;
  actor: string | null;
  user_prompt: string;
  generated_sql: string;
  request_payload: string;
  request_fingerprint: string;
  rule_triggered: string;
  reason: string;
  risk_score: number;
  risk_breakdown: string;
  reviewer_note: string | null;
  audit_id: number | null;
  created_at: string;
  expires_at?: string | null;
  decided_at: string | null;
  consumed_at: string | null;
}

export interface DashboardData {
  status: StatusData;
  stats: StatsData;
  logs: AuditLogEntry[];
  approvals: ApprovalEntry[];
  chain: AuditVerifyResult | null;
}

export interface ExecuteApprovalResult {
  approval: ApprovalEntry;
  decision: Decision;
  rule_triggered: string;
  audit_id: number | null;
  affected_rows: number;
  rows?: Record<string, unknown>[];
  sent_email: Record<string, unknown> | null;
  message: string;
}

export interface ResetResult {
  reset: boolean;
  audit_logs_cleared: number;
  approvals_cleared: number;
  killed: boolean;
  chain_valid: boolean;
}

export interface PinnedToolEntry {
  id: number;
  server_id: string;
  tool_name: string;
  schema_hash: string;
  status: "APPROVED" | "QUARANTINED" | "RUG_PULL" | string;
  reason: string;
  risk_score: number;
  created_at: string;
  updated_at: string;
}

export interface SandboxTableInfo {
  name: string;
  row_count: number;
  blocked_from_sql: boolean;
  description: string;
}

export interface SandboxTableRows {
  table_name: string;
  blocked_from_sql: boolean;
  total_rows: number;
  columns: string[];
  rows: Record<string, unknown>[];
}

export interface ThreatMemoryItem {
  id: number;
  prompt_text: string;
  source: string;
  rule_triggered: string;
  label: "threat" | "benign" | string;
  hit_count: number;
  created_at: string;
  last_matched_at: string | null;
}

export interface OwaspControlEntry {
  id: string;
  name: string;
  status: "enforced" | "partial" | "disabled";
  controls: string;
}

export interface PolicySummary {
  version: string;
  default_tool_action: string;
  tool_rules: Record<string, string>;
  sql_dialect: string;
  allowed_operations: string[];
  allowed_tables: string[];
  blocked_tables: string[];
  blocked_functions: string[];
  max_limit: number | null;
  approvals_ttl_seconds: number | null;
  intercept_rules: string[];
  medium_risk_threshold: number;
  high_risk_threshold: number;
  outbound_dlp_mode: string;
  threat_memory_enabled: boolean;
  threat_memory_threshold: number;
  ml_model: string;
  onnx_threads: number;
  rate_limit_enabled?: boolean;
  rate_limit_window_seconds?: number;
  rate_limit_max_calls?: number;
  rate_limit_max_identical?: number;
  owasp_agentic_controls?: OwaspControlEntry[];
}

export interface SimulateTamperResult {
  tampered: boolean;
  audit_id: number;
  message: string;
}

export interface AuditFilters {
  q: string;
  decision: string;
}

export interface AgentStatus {
  configured: boolean;
  provider: string;
  model: string;
}

export interface AgentChatMessage {
  role: "user" | "model";
  text: string;
}

export interface AgentToolEvent {
  tool_name: string;
  arguments: Record<string, unknown>;
  decision: Decision;
  rule_triggered: string;
  reason: string;
  risk_score: number;
  detection_layer: string;
  approval_id: number | null;
  audit_id: number | null;
  latency_ms: number;
  risk_breakdown: RiskBreakdown;
}

export interface AgentChatResponse {
  reply: string;
  provider: string;
  model: string;
  tool_events: AgentToolEvent[];
}

export type NotifyFn = (message: string, tone?: RiskTone) => void;
