/*
 * OverviewPage.tsx — Clear, calm overview of your AI agent security firewall.
 *
 *   1. Header with clear primary action (Open Agent Chat) + Sandbox & Policy
 *   2. 3-step visual flow strip (Ask Agent -> 5-Gate Firewall -> Audit & Approve)
 *   3. 4 clean KPI cards with icons
 *   4. 2-column grid: Recent Activity | Quick Connect & Engine Status
 */

import {
  Activity,
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  RefreshCw,
  ShieldBan,
  ShieldCheck,
} from "lucide-react";
import { Badge, CountUp } from "../components/Badge";
import { useCopy } from "../hooks/useCopy";
import type { AuditLogEntry, AuditVerifyResult, NotifyFn, StatsData, StatusData, TabId } from "../types";
import { decisionLabel, formatTime, riskTone, statusTone } from "../utils";

interface OverviewPageProps {
  stats: StatsData | null;
  recentLogs: AuditLogEntry[];
  status: StatusData | null;
  chainResult: AuditVerifyResult | null;
  loading: boolean;
  onRefresh: () => Promise<void> | void;
  onNotify: NotifyFn;
  onNavigate: (tab: TabId) => void;
  onSelectLog: (log: AuditLogEntry) => void;
}

export default function OverviewPage({
  stats,
  recentLogs,
  status,
  chainResult,
  loading,
  onRefresh,
  onNotify,
  onNavigate,
  onSelectLog,
}: OverviewPageProps) {
  const { copiedKey: copiedId, copy } = useCopy(onNotify, 1500);
  const origin = window.location.origin;

  const total = stats?.total_logs ?? 0;
  const allowed = stats?.allowed ?? 0;
  const blocked = stats?.blocked ?? 0;
  const pending = stats?.pending_approvals ?? 0;
  const pct = (n: number) => (total > 0 ? Math.round((n / total) * 100) : 0);
  const chainBroken = Boolean(chainResult && !chainResult.valid);

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Overview</h1>
          <p className="page-sub">
            Zero-trust firewall sitting between your AI agents and their tools.
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
          <button type="button" className="btn btn-sm" onClick={() => onNavigate("sandbox")}>
            <span>Sandbox &amp; Policy</span>
          </button>
          <button type="button" className="btn btn-sm btn-primary" onClick={() => onNavigate("agent")}>
            <Bot size={14} />
            <span>Open Agent Chat</span>
            <ArrowRight size={13} />
          </button>
        </div>
      </div>

      {/* 3-step visual mental model */}
      <section className="flow-strip" aria-label="How Banseki works">
        <button type="button" className="flow-step" onClick={() => onNavigate("agent")}>
          <span className="flow-step-icon">
            <Bot size={16} />
          </span>
          <span className="flow-step-text">
            <span className="flow-step-title">1. Ask the Agent</span>
            <span className="flow-step-desc">Run SQL or email tasks via /agent</span>
          </span>
        </button>

        <button type="button" className="flow-step" onClick={() => onNavigate("sandbox")}>
          <span className="flow-step-icon emerald">
            <ShieldCheck size={16} />
          </span>
          <span className="flow-step-text">
            <span className="flow-step-title">2. 5-Gate Firewall</span>
            <span className="flow-step-desc">Regex, ONNX ML, SQL AST &amp; DLP</span>
          </span>
        </button>

        <button type="button" className="flow-step" onClick={() => onNavigate(pending > 0 ? "approvals" : "audit")}>
          <span className="flow-step-icon amber">
            <Clock size={16} />
          </span>
          <span className="flow-step-text">
            <span className="flow-step-title">3. Audit &amp; Approve</span>
            <span className="flow-step-desc">
              {pending > 0 ? `${pending} waiting for review` : "SHA-256 hash-chained log"}
            </span>
          </span>
        </button>
      </section>

      {/* Summary metrics */}
      <section className="metric-strip">
        <button type="button" className="metric-cell" style={{ cursor: "pointer" }} onClick={() => onNavigate("audit")}>
          <div className="metric-head">
            <span className="metric-label">Inspected</span>
            <span className="metric-icon"><Activity size={13} /></span>
          </div>
          <span className="metric-value">
            {loading && !stats ? "—" : <CountUp value={total} />}
          </span>
          <span className="metric-sub">
            {stats && total > 0 ? `${Number(stats.avg_latency_ms).toFixed(0)} ms avg` : "Waiting for traffic"}
          </span>
        </button>

        <button type="button" className="metric-cell" style={{ cursor: "pointer" }} onClick={() => onNavigate("audit")}>
          <div className="metric-head">
            <span className="metric-label">Allowed</span>
            <span className="metric-icon emerald"><CheckCircle2 size={13} /></span>
          </div>
          <span className="metric-value" style={{ color: allowed > 0 ? "var(--emerald)" : undefined }}>
            {loading && !stats ? "—" : <CountUp value={allowed} />}
          </span>
          <span className="metric-sub">{pct(allowed)}% passed</span>
        </button>

        <button type="button" className="metric-cell" style={{ cursor: "pointer" }} onClick={() => onNavigate("audit")}>
          <div className="metric-head">
            <span className="metric-label">Blocked</span>
            <span className="metric-icon crimson"><ShieldBan size={13} /></span>
          </div>
          <span className="metric-value" style={{ color: blocked > 0 ? "var(--crimson)" : undefined }}>
            {loading && !stats ? "—" : <CountUp value={blocked} />}
          </span>
          <span className="metric-sub">{pct(blocked)}% stopped</span>
        </button>

        <button type="button" className="metric-cell" style={{ cursor: "pointer" }} onClick={() => onNavigate("approvals")}>
          <div className="metric-head">
            <span className="metric-label">Pending Approval</span>
            <span className="metric-icon amber"><Clock size={13} /></span>
          </div>
          <span className="metric-value" style={{ color: pending > 0 ? "var(--amber)" : undefined }}>
            {loading && !stats ? "—" : <CountUp value={pending} />}
          </span>
          <span className="metric-sub">{pending > 0 ? "Click to review" : "Queue empty"}</span>
        </button>
      </section>

      {/* Primary workspace: Recent Activity | Quick Connect & Engine */}
      <div className="home-grid">
        <section className="panel" style={{ display: "flex", flexDirection: "column", gap: "12px", minWidth: 0 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
            <div>
              <h2 className="panel-title">Recent Activity</h2>
              <p className="subtle" style={{ margin: "2px 0 0", fontSize: "0.78rem" }}>
                Click any row to inspect the verdict, risk breakdown, and SHA-256 link.
              </p>
            </div>
            <div style={{ display: "flex", gap: "6px", flexShrink: 0 }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void onRefresh()}
                disabled={loading}
                title="Refresh activity"
              >
                <RefreshCw size={13} className={loading ? "spin-icon" : ""} />
                <span>Refresh</span>
              </button>
              <button type="button" className="btn btn-sm" onClick={() => onNavigate("audit")}>
                View all
              </button>
            </div>
          </div>

          {recentLogs.length === 0 ? (
            <div className="empty-box" style={{ flex: 1, padding: "44px 16px" }}>
              <Bot size={26} />
              <strong style={{ color: "var(--text-secondary)", fontWeight: 500 }}>No inspected tool calls yet</strong>
              <span style={{ fontSize: "0.82rem", maxWidth: "360px" }}>
                Try a safe query, a destructive SQL command, or an email draft in <strong>Agent Chat</strong> to watch Banseki inspect every call live.
              </span>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                style={{ marginTop: "6px" }}
                onClick={() => onNavigate("agent")}
              >
                <Bot size={13} />
                <span>Start in Agent Chat</span>
                <ArrowRight size={13} />
              </button>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Decision</th>
                    <th>Risk</th>
                    <th>Tool</th>
                    <th>Prompt / SQL</th>
                    <th>Time</th>
                  </tr>
                </thead>
                <tbody>
                  {recentLogs.slice(0, 8).map((log) => (
                    <tr
                      key={log.id}
                      className="clickable-row"
                      onClick={() => onSelectLog(log)}
                      title="Click to inspect full details & SHA-256 hash"
                    >
                      <td>
                        <Badge tone={statusTone(log.decision)}>{decisionLabel(log.decision)}</Badge>
                      </td>
                      <td className="mono" style={{ color: `var(--${riskTone(log.risk_score)})`, fontWeight: 600 }}>
                        {log.risk_score}
                      </td>
                      <td className="mono">{log.tool_name}</td>
                      <td className="cell-truncate">{log.user_prompt || log.generated_sql || "—"}</td>
                      <td className="subtle" style={{ whiteSpace: "nowrap" }}>{formatTime(log.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <aside className="panel" style={{ display: "grid", gap: "14px" }}>
          <div>
            <h2 className="panel-title">Connect &amp; Engine</h2>
            <p className="subtle" style={{ margin: "2px 0 0", fontSize: "0.78rem" }}>
              Point any MCP client or REST agent at Banseki.
            </p>
          </div>

          <div className="connect-item">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="field-label">MCP Proxy</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void copy("mcp", `${origin}/mcp`, "MCP URL")}
              >
                {copiedId === "mcp" ? <Check size={12} /> : <Copy size={12} />}
                <span>Copy</span>
              </button>
            </div>
            <code className="mono" style={{ fontSize: "0.78rem", wordBreak: "break-all" }}>
              {origin}/mcp
            </code>
          </div>

          <div className="connect-item">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="field-label">REST Firewall API</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void copy("rest", `${origin}/v1/evaluate`, "REST API URL")}
              >
                {copiedId === "rest" ? <Check size={12} /> : <Copy size={12} />}
                <span>Copy</span>
              </button>
            </div>
            <code className="mono" style={{ fontSize: "0.78rem", wordBreak: "break-all" }}>
              POST {origin}/v1/evaluate
            </code>
          </div>

          <div style={{ display: "grid", gap: "6px", paddingTop: "8px", borderTop: "1px solid var(--border)" }}>
            <span className="field-label">Active Engine</span>
            <div className="engine-kv-list">
              <div className="engine-kv">
                <span className="subtle">ML Model</span>
                <span className="mono">{status?.ml_model || "bguard"}</span>
              </div>
              <div className="engine-kv">
                <span className="subtle">Runtime</span>
                <span className="mono">{status?.ml_device || "CPU"}</span>
              </div>
              <div className="engine-kv">
                <span className="subtle">Database</span>
                <span className="mono">{status?.database_backend || "postgresql"}</span>
              </div>
              <div className="engine-kv">
                <span className="subtle">Audit Chain</span>
                <Badge tone={!chainResult ? "slate" : chainBroken ? "crimson" : "emerald"}>
                  {!chainResult ? "Unchecked" : chainBroken ? "Mismatch" : `Intact (${chainResult.total_logs})`}
                </Badge>
              </div>
            </div>
          </div>
        </aside>
      </div>
    </>
  );
}
