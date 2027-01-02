/*
 * api.ts — Thin same-origin fetch wrapper for Banseki's React console.
 */

import type {
  AgentChatMessage,
  AgentChatResponse,
  AgentStatus,
  ApprovalEntry,
  AuditVerifyResult,
  DashboardData,
  ExecuteApprovalResult,
  PinnedToolEntry,
  PolicySummary,
  ResetResult,
  SandboxTableInfo,
  SandboxTableRows,
  SimulateTamperResult,
  StatusData,
  ThreatMemoryItem,
} from "./types";

const KEY_STORAGE = "banseki_api_key";

export interface ApiError extends Error {
  status?: number;
}

export function getStoredApiKey(): string {
  try {
    return window.sessionStorage.getItem(KEY_STORAGE) || "";
  } catch {
    return "";
  }
}

export function setStoredApiKey(value: string): string {
  const clean = (value || "").trim();
  try {
    if (clean) window.sessionStorage.setItem(KEY_STORAGE, clean);
    else window.sessionStorage.removeItem(KEY_STORAGE);
  } catch {
    /* ignore storage errors */
  }
  return clean;
}

function buildAuthHeaders(extra?: HeadersInit, includeJson = false): Record<string, string> {
  const headers: Record<string, string> = {};
  if (includeJson) headers["Content-Type"] = "application/json";
  if (extra) {
    new Headers(extra).forEach((value, key) => {
      headers[key] = value;
    });
  }
  const key = getStoredApiKey();
  if (key) headers["X-API-Key"] = key;
  return headers;
}

async function parseApiError(res: Response): Promise<ApiError> {
  let detail = `Request failed (${res.status})`;
  try {
    const body = (await res.json()) as { detail?: unknown };
    if (typeof body?.detail === "string") detail = body.detail;
  } catch {
    /* keep HTTP status fallback */
  }
  const err: ApiError = new Error(detail);
  err.status = res.status;
  return err;
}

async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const includeJson = options.body !== undefined;
  const res = await fetch(path, {
    ...options,
    headers: buildAuthHeaders(options.headers, includeJson),
  });
  if (!res.ok) throw await parseApiError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export interface FetchDashboardParams {
  decision?: string;
  q?: string;
  approvalStatus?: string;
  includeChain?: boolean;
  signal?: AbortSignal;
}

export function fetchDashboard({
  decision = "ALL",
  q = "",
  approvalStatus = "PENDING",
  includeChain = true,
  signal,
}: FetchDashboardParams = {}): Promise<DashboardData> {
  const params = new URLSearchParams({ approval_status: approvalStatus || "ALL" });
  if (decision && decision !== "ALL") params.set("decision", decision);
  if (q && q.trim()) params.set("q", q.trim());
  if (!includeChain) params.set("include_chain", "false");
  return apiFetch<DashboardData>(`/api/dashboard?${params.toString()}`, { signal });
}

export const fetchRecentLogs = (limit = 8, signal?: AbortSignal): Promise<DashboardData["logs"]> =>
  apiFetch<DashboardData["logs"]>(`/api/logs?limit=${limit}`, { signal });

export const toggleKillSwitch = (killed: boolean): Promise<StatusData> =>
  apiFetch<StatusData>("/api/kill-switch", {
    method: "POST",
    body: JSON.stringify({ killed: Boolean(killed) }),
  });

export const verifyAuditChain = (): Promise<AuditVerifyResult> =>
  apiFetch<AuditVerifyResult>("/api/audit/verify");

export const approveRequest = (id: number, note = ""): Promise<ApprovalEntry> =>
  apiFetch<ApprovalEntry>(`/api/approvals/${id}/approve`, {
    method: "POST",
    body: JSON.stringify({ note: note.trim() || null }),
  });

export const denyRequest = (id: number, note = ""): Promise<ApprovalEntry> =>
  apiFetch<ApprovalEntry>(`/api/approvals/${id}/deny`, {
    method: "POST",
    body: JSON.stringify({ note: note.trim() || null }),
  });

export const executeApproval = (id: number, note = ""): Promise<ExecuteApprovalResult> =>
  apiFetch<ExecuteApprovalResult>(`/api/approvals/${id}/execute`, {
    method: "POST",
    body: JSON.stringify({ note: note.trim() || null }),
  });

export const fetchMcpPins = (serverId?: string): Promise<PinnedToolEntry[]> => {
  const qs = serverId ? `?server_id=${encodeURIComponent(serverId)}` : "";
  return apiFetch<PinnedToolEntry[]>(`/api/mcp/pins${qs}`);
};

export const approveMcpPin = (toolName: string, serverId = "builtin"): Promise<PinnedToolEntry> =>
  apiFetch<PinnedToolEntry>(
    `/api/mcp/pins/${encodeURIComponent(toolName)}/approve?server_id=${encodeURIComponent(serverId)}`,
    { method: "POST", body: "{}" },
  );

export const simulateRugPull = (toolName: string, serverId = "builtin"): Promise<PinnedToolEntry> =>
  apiFetch<PinnedToolEntry>(
    `/api/mcp/pins/${encodeURIComponent(toolName)}/simulate-rug-pull?server_id=${encodeURIComponent(serverId)}`,
    { method: "POST", body: "{}" },
  );

export const resetSandbox = (): Promise<ResetResult> =>
  apiFetch<ResetResult>("/api/sandbox/reset", { method: "POST", body: "{}" });

export const fetchSandboxTables = (): Promise<SandboxTableInfo[]> =>
  apiFetch<SandboxTableInfo[]>("/api/sandbox/tables");

export const fetchSandboxRows = (tableName: string, limit = 25): Promise<SandboxTableRows> =>
  apiFetch<SandboxTableRows>(`/api/sandbox/tables/${encodeURIComponent(tableName)}?limit=${limit}`);

export const fetchMemory = (limit = 100): Promise<ThreatMemoryItem[]> =>
  apiFetch<ThreatMemoryItem[]>(`/api/memory?limit=${limit}`);

export const deleteMemory = (id: number): Promise<void> =>
  apiFetch<void>(`/api/memory/${id}`, { method: "DELETE" });

export const fetchPolicy = (): Promise<PolicySummary> =>
  apiFetch<PolicySummary>("/api/policy");

export const simulateAuditTamper = (): Promise<SimulateTamperResult> =>
  apiFetch<SimulateTamperResult>("/api/audit/simulate-tamper", { method: "POST", body: "{}" });

export const fetchAgentStatus = (): Promise<AgentStatus> =>
  apiFetch<AgentStatus>("/api/agent/status");

export const sendAgentChat = (
  messages: AgentChatMessage[],
  sessionId?: string,
): Promise<AgentChatResponse> =>
  apiFetch<AgentChatResponse>("/api/agent/chat", {
    method: "POST",
    body: JSON.stringify({
      messages,
      ...(sessionId ? { session_id: sessionId } : {}),
    }),
  });
