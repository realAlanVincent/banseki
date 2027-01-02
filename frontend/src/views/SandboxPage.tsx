/*
 * SandboxPage.tsx — Calm, visual inspector for live demo & debugging:
 *   1. Database      -> read-only rows for orders, users, invoices, support_tickets, emails, internal_secrets
 *   2. Threat Memory -> learned threat vs verified-benign entries (with delete)
 *   3. Tool Pins     -> SHA-256 pinned MCP tools with live Rug-Pull simulation
 *   4. Policy        -> crisp read-only view of active banseki.yaml rules & thresholds
 */

import {
  Brain,
  Database,
  Lock,
  Pin,
  RefreshCw,
  Shield,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  type ApiError,
  approveMcpPin,
  deleteMemory,
  fetchMcpPins,
  fetchMemory,
  fetchPolicy,
  fetchSandboxRows,
  fetchSandboxTables,
  simulateRugPull,
} from "../api";
import { Badge } from "../components/Badge";
import PinnedToolsTable from "../components/PinnedToolsTable";
import type {
  NotifyFn,
  PinnedToolEntry,
  PolicySummary,
  SandboxTableInfo,
  SandboxTableRows,
  ThreatMemoryItem,
} from "../types";
import { formatTime } from "../utils";

type SandboxTab = "database" | "memory" | "pins" | "policy";

interface SandboxPageProps {
  onNotify: NotifyFn;
  refreshKey: number;
}

export default function SandboxPage({ onNotify, refreshKey }: SandboxPageProps) {
  const [subTab, setSubTab] = useState<SandboxTab>("database");
  const [tables, setTables] = useState<SandboxTableInfo[]>([]);
  const [selectedTable, setSelectedTable] = useState<string>("orders");
  const [tableData, setTableData] = useState<SandboxTableRows | null>(null);
  const [memory, setMemory] = useState<ThreatMemoryItem[]>([]);
  const [pins, setPins] = useState<PinnedToolEntry[]>([]);
  const [policy, setPolicy] = useState<PolicySummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [deletingId, setDeletingId] = useState<number | null>(null);
  const [pinBusyId, setPinBusyId] = useState<string | null>(null);

  const loadDatabase = useCallback(
    async (tableName: string) => {
      setLoading(true);
      try {
        const [tbls, rows] = await Promise.all([
          fetchSandboxTables(),
          fetchSandboxRows(tableName, 30),
        ]);
        setTables(tbls);
        setTableData(rows);
      } catch (err) {
        onNotify((err as ApiError).message || "Failed to load sandbox database", "crimson");
      } finally {
        setLoading(false);
      }
    },
    [onNotify],
  );

  const loadMemory = useCallback(async () => {
    setLoading(true);
    try {
      setMemory(await fetchMemory(100));
    } catch (err) {
      onNotify((err as ApiError).message || "Failed to load threat memory", "crimson");
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  const loadPins = useCallback(async () => {
    setLoading(true);
    try {
      setPins(await fetchMcpPins());
    } catch (err) {
      onNotify((err as ApiError).message || "Failed to load pinned tools", "crimson");
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  const loadPolicy = useCallback(async () => {
    setLoading(true);
    try {
      setPolicy(await fetchPolicy());
    } catch (err) {
      onNotify((err as ApiError).message || "Failed to load policy", "crimson");
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    let active = true;
    const run = async () => {
      try {
        if (subTab === "database") {
          const [tbls, rows] = await Promise.all([
            fetchSandboxTables(),
            fetchSandboxRows(selectedTable, 30),
          ]);
          if (active) {
            setTables(tbls);
            setTableData(rows);
          }
        } else if (subTab === "memory") {
          const items = await fetchMemory(100);
          if (active) setMemory(items);
        } else if (subTab === "pins") {
          const pinItems = await fetchMcpPins();
          if (active) setPins(pinItems);
        } else {
          const summary = await fetchPolicy();
          if (active) setPolicy(summary);
        }
      } catch (err) {
        if (active) {
          onNotify((err as ApiError).message || "Failed to load sandbox data", "crimson");
        }
      }
    };
    void run();
    return () => {
      active = false;
    };
  }, [subTab, selectedTable, refreshKey, onNotify]);

  async function handleDeleteMemory(id: number) {
    setDeletingId(id);
    try {
      await deleteMemory(id);
      setMemory((prev) => prev.filter((item) => item.id !== id));
      onNotify(`Removed memory entry #${id}`, "emerald");
    } catch (err) {
      onNotify((err as ApiError).message || "Failed to delete entry", "crimson");
    } finally {
      setDeletingId(null);
    }
  }

  async function handleApprovePin(pin: PinnedToolEntry) {
    const key = `${pin.server_id}:${pin.tool_name}`;
    setPinBusyId(`pin:${key}`);
    try {
      await approveMcpPin(pin.tool_name, pin.server_id);
      onNotify(`Approved and re-pinned '${pin.tool_name}'`, "emerald");
      setPins(await fetchMcpPins());
    } catch (err) {
      onNotify((err as ApiError).message || `Failed to approve '${pin.tool_name}'`, "crimson");
    } finally {
      setPinBusyId(null);
    }
  }

  async function handleSimulateRugPull(pin: PinnedToolEntry) {
    const key = `${pin.server_id}:${pin.tool_name}`;
    setPinBusyId(`rug:${key}`);
    try {
      await simulateRugPull(pin.tool_name, pin.server_id);
      onNotify(`Simulated rug-pull on '${pin.tool_name}' — calls blocked`, "amber");
      setPins(await fetchMcpPins());
    } catch (err) {
      onNotify((err as ApiError).message || `Failed to simulate rug-pull on '${pin.tool_name}'`, "crimson");
    } finally {
      setPinBusyId(null);
    }
  }

  return (
    <div style={{ display: "grid", gap: "18px" }}>
      <div className="page-head">
        <div>
          <h1 className="page-title">Sandbox &amp; Policy</h1>
          <p className="page-sub">
            Inspect the live sandbox tables, learned vector memory, and active <code className="mono">banseki.yaml</code> rules — no terminal needed.
          </p>
        </div>
        <button
          type="button"
          className="btn"
          disabled={loading}
          onClick={() => {
            if (subTab === "database") void loadDatabase(selectedTable);
            else if (subTab === "memory") void loadMemory();
            else if (subTab === "pins") void loadPins();
            else void loadPolicy();
          }}
        >
          <RefreshCw size={14} className={loading ? "spin-icon" : ""} />
          <span>Refresh</span>
        </button>
      </div>

      <div className="underline-tabs" role="tablist" aria-label="Sandbox sections">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "database"}
          className={`underline-tab ${subTab === "database" ? "active" : ""}`}
          onClick={() => setSubTab("database")}
        >
          <Database size={14} />
          <span>Database</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "memory"}
          className={`underline-tab ${subTab === "memory" ? "active" : ""}`}
          onClick={() => setSubTab("memory")}
        >
          <Brain size={14} />
          <span>Threat Memory{memory.length > 0 ? ` (${memory.length})` : ""}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "pins"}
          className={`underline-tab ${subTab === "pins" ? "active" : ""}`}
          onClick={() => setSubTab("pins")}
        >
          <Pin size={14} />
          <span>Tool Pins</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "policy"}
          className={`underline-tab ${subTab === "policy" ? "active" : ""}`}
          onClick={() => setSubTab("policy")}
        >
          <Shield size={14} />
          <span>Active Policy</span>
        </button>
      </div>

      {subTab === "database" && (
        <div style={{ display: "grid", gap: "14px" }}>
          <div className="sandbox-table-pills">
            {tables.map((tbl) => {
              const active = tbl.name === selectedTable;
              return (
                <button
                  key={tbl.name}
                  type="button"
                  className={`sandbox-pill ${active ? "active" : ""} ${tbl.blocked_from_sql ? "locked" : ""}`}
                  onClick={() => setSelectedTable(tbl.name)}
                  title={tbl.description}
                >
                  {tbl.blocked_from_sql ? <Lock size={12} /> : <Database size={12} />}
                  <span className="mono">{tbl.name}</span>
                  <span className="sandbox-pill-count">{tbl.row_count}</span>
                </button>
              );
            })}
          </div>

          {tableData && (
            <div className="panel" style={{ padding: "14px 16px", display: "grid", gap: "10px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                <span className="mono" style={{ fontWeight: 700, fontSize: "0.95rem" }}>
                  {tableData.table_name}
                </span>
                {tableData.blocked_from_sql ? (
                  <Badge tone="crimson">Blocked from SQL</Badge>
                ) : (
                  <Badge tone="emerald">Allowlisted SELECT</Badge>
                )}
                <span className="subtle" style={{ fontSize: "0.8rem", marginLeft: "auto" }}>
                  Showing {tableData.rows.length} of {tableData.total_rows} rows (read-only)
                </span>
              </div>

              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      {tableData.columns.map((col) => (
                        <th key={col} className="mono">{col}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {tableData.rows.length === 0 ? (
                      <tr>
                        <td colSpan={Math.max(1, tableData.columns.length)}>
                          <div className="empty-box">
                            <Database size={20} />
                            <span style={{ fontSize: "0.82rem" }}>Table is empty right now.</span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      tableData.rows.map((row, idx) => (
                        <tr key={String(row.id ?? idx)} className="stagger-row">
                          {tableData.columns.map((col) => {
                            const raw = row[col];
                            const val = raw === null || raw === undefined ? "—" : String(raw);
                            return (
                              <td
                                key={col}
                                className="cell-truncate mono"
                                style={{ fontSize: "0.78rem", maxWidth: "240px" }}
                                title={val}
                              >
                                {val}
                              </td>
                            );
                          })}
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {subTab === "memory" && (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Type</th>
                <th>Prompt Snippet</th>
                <th>Source</th>
                <th>Hits</th>
                <th>Added</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {memory.length === 0 ? (
                <tr>
                  <td colSpan={7}>
                    <div className="empty-box">
                      <Brain size={22} />
                      <strong style={{ color: "var(--text-secondary)", fontWeight: 500 }}>No learned embeddings yet</strong>
                      <span style={{ fontSize: "0.82rem" }}>
                        Block a prompt injection or approve/deny an AI alert from Agent Chat or <code className="mono">/mcp</code> to see vector memory populate live.
                      </span>
                    </div>
                  </td>
                </tr>
              ) : (
                memory.map((item) => (
                  <tr key={item.id} className="stagger-row">
                    <td className="mono subtle">{item.id}</td>
                    <td>
                      <Badge tone={item.label === "benign" ? "emerald" : "crimson"}>
                        {item.label === "benign" ? "Verified Benign" : "Threat"}
                      </Badge>
                    </td>
                    <td className="cell-truncate" style={{ maxWidth: "360px" }} title={item.prompt_text}>
                      {item.prompt_text}
                    </td>
                    <td className="mono subtle" style={{ fontSize: "0.75rem" }}>{item.source}</td>
                    <td className="mono">{item.hit_count}</td>
                    <td className="subtle" style={{ fontSize: "0.78rem", whiteSpace: "nowrap" }}>
                      {formatTime(item.created_at)}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        title="Remove from memory"
                        disabled={deletingId === item.id}
                        onClick={() => void handleDeleteMemory(item.id)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {subTab === "pins" && (
        <PinnedToolsTable
          pins={pins}
          busyId={pinBusyId}
          onApprovePin={(pin) => void handleApprovePin(pin)}
          onSimulateRugPull={(pin) => void handleSimulateRugPull(pin)}
        />
      )}

      {subTab === "policy" && policy && (
        <div className="policy-grid">
          <div className="panel policy-card">
            <div className="policy-card-head">
              <ShieldCheck size={16} style={{ color: "var(--emerald)" }} />
              <h3>SQL AST Firewall</h3>
              <Badge tone="blue">{policy.sql_dialect}</Badge>
            </div>
            <div className="policy-section">
              <span className="policy-label">Allowed Tables</span>
              <div className="policy-chips">
                {policy.allowed_tables.map((t) => (
                  <Badge key={t} tone="emerald">{t}</Badge>
                ))}
              </div>
            </div>
            <div className="policy-section">
              <span className="policy-label">Blocked Tables</span>
              <div className="policy-chips">
                {policy.blocked_tables.map((t) => (
                  <Badge key={t} tone="crimson">{t}</Badge>
                ))}
              </div>
            </div>
            <div className="policy-meta mono">
              Ops: {policy.allowed_operations.join(", ").toUpperCase()} · Max LIMIT: {policy.max_limit ?? "unlimited"}
            </div>
          </div>

          <div className="panel policy-card">
            <div className="policy-card-head">
              <Brain size={16} style={{ color: "var(--accent)" }} />
              <h3>Local AI Engine</h3>
              <Badge tone="blue">threads={policy.onnx_threads}</Badge>
            </div>
            <div className="policy-kv">
              <span>Local Model</span>
              <code className="mono">{policy.ml_model}</code>
            </div>
            <div className="policy-kv">
              <span>Risk Bands (Allow / HITL / Block)</span>
              <code className="mono">
                {policy.medium_risk_threshold === 0
                  ? `none / 0–${Math.max(0, policy.high_risk_threshold - 1)} / ${policy.high_risk_threshold}–100`
                  : `0–${policy.medium_risk_threshold - 1} / ${policy.medium_risk_threshold}–${Math.max(policy.medium_risk_threshold, policy.high_risk_threshold - 1)} / ${policy.high_risk_threshold}–100`}
              </code>
            </div>
            <div className="policy-kv">
              <span>Memory Match Threshold</span>
              <code className="mono">{policy.threat_memory_threshold} ({policy.threat_memory_enabled ? "ON" : "OFF"})</code>
            </div>
            <div className="policy-kv">
              <span>Outbound DLP Mode</span>
              <Badge tone={policy.outbound_dlp_mode === "block" ? "crimson" : "amber"}>
                {policy.outbound_dlp_mode}
              </Badge>
            </div>
          </div>

          <div className="panel policy-card">
            <div className="policy-card-head">
              <Lock size={16} style={{ color: "var(--amber)" }} />
              <h3>Tools &amp; Approvals</h3>
              <Badge tone="slate">default: {policy.default_tool_action}</Badge>
            </div>
            <div className="policy-section">
              <span className="policy-label">Tool Rules</span>
              <div style={{ display: "grid", gap: "6px" }}>
                {Object.entries(policy.tool_rules).map(([tool, action]) => (
                  <div key={tool} className="policy-kv">
                    <code className="mono">{tool}</code>
                    <Badge tone={action === "allow" ? "emerald" : action === "require_approval" ? "amber" : "crimson"}>
                      {action}
                    </Badge>
                  </div>
                ))}
              </div>
            </div>
            <div className="policy-section">
              <span className="policy-label">
                HITL Intercept Rules (TTL {policy.approvals_ttl_seconds !== null ? `${policy.approvals_ttl_seconds}s` : "disabled"})
              </span>
              <div className="policy-chips">
                {policy.intercept_rules.map((r) => (
                  <Badge key={r} tone="amber">{r}</Badge>
                ))}
              </div>
            </div>
            {policy.rate_limit_enabled !== undefined && (
              <div className="policy-kv">
                <span>Loop / Rate Circuit Breaker</span>
                <code className="mono">
                  {policy.rate_limit_enabled
                    ? `${policy.rate_limit_max_identical} identical / ${policy.rate_limit_max_calls} total per ${policy.rate_limit_window_seconds}s`
                    : "OFF"}
                </code>
              </div>
            )}
          </div>

          {Array.isArray(policy.owasp_agentic_controls) && policy.owasp_agentic_controls.length > 0 && (
            <div className="panel policy-card" style={{ gridColumn: "1 / -1" }}>
              <div className="policy-card-head">
                <ShieldCheck size={16} style={{ color: "var(--emerald)" }} />
                <h3>OWASP Agentic Top 10 (2026) Coverage</h3>
                <Badge tone="emerald">
                  {policy.owasp_agentic_controls.filter((c) => c.status === "enforced").length}/
                  {policy.owasp_agentic_controls.length} enforced
                </Badge>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Risk</th>
                      <th>Status</th>
                      <th>Banseki Controls</th>
                    </tr>
                  </thead>
                  <tbody>
                    {policy.owasp_agentic_controls.map((ctrl) => (
                      <tr key={ctrl.id}>
                        <td className="mono" style={{ fontWeight: 600, whiteSpace: "nowrap" }}>{ctrl.id}</td>
                        <td style={{ whiteSpace: "nowrap" }}>{ctrl.name}</td>
                        <td>
                          <Badge
                            tone={
                              ctrl.status === "enforced"
                                ? "emerald"
                                : ctrl.status === "partial"
                                  ? "amber"
                                  : "slate"
                            }
                          >
                            {ctrl.status}
                          </Badge>
                        </td>
                        <td className="muted">{ctrl.controls}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
