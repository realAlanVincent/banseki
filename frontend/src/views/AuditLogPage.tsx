/*
 * AuditLogPage.tsx — Searchable SHA-256 hash-chained audit trail with real integrity verification.
 */

import { Crosshair, FlaskConical, Link2, RefreshCw, RotateCcw, ScrollText, Search, ShieldAlert, ShieldCheck, Unlink } from "lucide-react";
import type { Dispatch, SetStateAction } from "react";
import { Badge } from "../components/Badge";
import type { AuditFilters, AuditLogEntry, AuditVerifyResult } from "../types";
import { formatTime, layerLabel, riskTone, shortHash, statusTone } from "../utils";

const DECISION_FILTERS = [
  { value: "ALL", label: "All" },
  { value: "ALLOWED", label: "Allowed" },
  { value: "BLOCKED", label: "Blocked" },
  { value: "REQUIRE_APPROVAL", label: "Paused" },
  { value: "APPROVED", label: "Approved" },
] as const;

interface AuditLogPageProps {
  logs: AuditLogEntry[];
  loading: boolean;
  filters: AuditFilters;
  onChangeFilters: Dispatch<SetStateAction<AuditFilters>>;
  chainResult: AuditVerifyResult | null;
  verifying: boolean;
  tampering: boolean;
  resetting: boolean;
  onRefresh: () => void;
  onVerifyChain: () => void;
  onSimulateTamper: () => void;
  onReset: () => void;
  onSelectLog: (log: AuditLogEntry) => void;
}

export default function AuditLogPage({
  logs,
  loading,
  filters,
  onChangeFilters,
  chainResult,
  verifying,
  tampering,
  resetting,
  onRefresh,
  onVerifyChain,
  onSimulateTamper,
  onReset,
  onSelectLog,
}: AuditLogPageProps) {
  const isBroken = Boolean(chainResult && !chainResult.valid);
  const brokenId = chainResult?.broken_id ?? null;
  const tamperedIds = chainResult?.tampered_ids ?? (brokenId !== null ? [brokenId] : []);
  const tamperedSet = new Set<number>(tamperedIds);

  function jumpToRow() {
    if (!brokenId) return;
    const match = logs.find((r) => r.id === brokenId);
    if (match) onSelectLog(match);
    document.getElementById(`audit-row-${brokenId}`)?.scrollIntoView({ behavior: "smooth", block: "center" });
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Audit Log</h1>
          <p className="page-sub">
            Every inspected tool call is recorded in a SHA-256 hash chain starting from <code className="mono">GENESIS</code>.
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <button
            type="button"
            className="btn btn-sm"
            onClick={onSimulateTamper}
            disabled={tampering || logs.length === 0}
            title="Demo: slightly alter the newest audit row without updating its hash"
          >
            <FlaskConical size={13} />
            <span>{tampering ? "Tampering..." : "Simulate Tamper"}</span>
          </button>
          <button type="button" className="btn" onClick={onVerifyChain} disabled={verifying}>
            <ShieldCheck size={14} className={verifying ? "spin-icon" : ""} />
            <span>{verifying ? "Verifying..." : "Verify Integrity"}</span>
          </button>
        </div>
      </div>

      {isBroken && (
        <div className="banner banner-crimson" role="alert">
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <ShieldAlert size={16} />
            <span>
              <strong>Integrity mismatch detected</strong> at{" "}
              <code className="mono">{tamperedIds.map((id) => `#${id}`).join(", ")}</code> — stored hash does not match row contents.
            </span>
          </div>
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            <button type="button" className="btn btn-sm btn-crimson-solid" onClick={jumpToRow}>
              <Crosshair size={13} />
              <span>Inspect #{brokenId}</span>
            </button>
            <button type="button" className="btn btn-sm" onClick={onReset} disabled={resetting}>
              <RotateCcw size={13} className={resetting ? "spin-icon" : ""} />
              <span>Reset</span>
            </button>
          </div>
        </div>
      )}

      <div className="panel" style={{ display: "flex", gap: "10px", flexWrap: "wrap", alignItems: "center", padding: "12px 14px" }}>
        <div style={{ position: "relative", flex: "1 1 220px", display: "flex", alignItems: "center" }}>
          <Search size={14} style={{ position: "absolute", left: "11px", color: "var(--text-muted)" }} />
          <input
            id="audit-search"
            name="q"
            type="search"
            className="input"
            style={{ paddingLeft: "32px" }}
            placeholder="Search prompt, SQL, rule, or tool..."
            value={filters.q}
            onChange={(e) => onChangeFilters((prev) => ({ ...prev, q: e.target.value }))}
            aria-label="Search audit logs"
          />
        </div>

        <div className="segmented" role="group" aria-label="Filter by decision">
          {DECISION_FILTERS.map((d) => (
            <button
              key={d.value}
              type="button"
              className={`seg-btn ${filters.decision === d.value ? "active" : ""}`}
              onClick={() => onChangeFilters((prev) => ({ ...prev, decision: d.value }))}
            >
              {d.label}
            </button>
          ))}
        </div>

        <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={loading} title="Refresh logs">
          <RefreshCw size={13} className={loading ? "spin-icon" : ""} />
        </button>
      </div>

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Decision</th>
              <th>Risk</th>
              <th>Layer</th>
              <th>Tool</th>
              <th>Rule</th>
              <th>Prompt / SQL</th>
              <th>Chain</th>
              <th>Time</th>
            </tr>
          </thead>
          <tbody>
            {logs.length === 0 ? (
              <tr>
                <td colSpan={9}>
                  <div className="empty-box">
                    <ScrollText size={22} />
                    <strong style={{ color: "var(--text-secondary)", fontWeight: 500 }}>No matching records</strong>
                    <span style={{ fontSize: "0.82rem" }}>Adjust filters or inspect a tool call from Overview.</span>
                  </div>
                </td>
              </tr>
            ) : (
              logs.map((row) => {
                const isTampered = isBroken && tamperedSet.has(row.id);
                const isDownstream = isBroken && !isTampered && brokenId !== null && row.id > brokenId;
                const rowClass = isTampered ? "row-tampered" : isDownstream ? "row-broken" : "";
                return (
                  <tr
                    key={row.id}
                    id={`audit-row-${row.id}`}
                    className={`clickable-row ${rowClass}`.trim()}
                    onClick={() => onSelectLog(row)}
                  >
                    <td className="mono subtle">{row.id}</td>
                    <td>
                      <div style={{ display: "flex", gap: "4px", flexWrap: "wrap", alignItems: "center" }}>
                        <Badge tone={statusTone(row.decision)}>{row.decision}</Badge>
                        {isTampered && <Badge tone="crimson">Mismatch</Badge>}
                      </div>
                    </td>
                    <td className="mono" style={{ color: `var(--${riskTone(row.risk_score)})` }}>
                      {row.risk_score ?? 0}
                    </td>
                    <td><Badge tone="blue">{layerLabel(row.detection_layer)}</Badge></td>
                    <td className="mono">{row.tool_name}</td>
                    <td className="mono subtle" style={{ fontSize: "0.75rem" }}>{row.rule_triggered}</td>
                    <td className="cell-truncate" title={row.user_prompt || row.generated_sql || undefined}>
                      {row.user_prompt || row.generated_sql || "—"}
                    </td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <span
                        className={`chain-pill mono ${isTampered || isDownstream ? "broken" : "intact"}`}
                        title={`${shortHash(row.prev_hash, 6)} -> ${shortHash(row.curr_hash, 6)}`}
                      >
                        {isTampered || isDownstream ? <Unlink size={11} aria-hidden="true" /> : <Link2 size={11} aria-hidden="true" />}
                        <span>{shortHash(row.curr_hash, 4)}</span>
                      </span>
                    </td>
                    <td className="subtle" style={{ fontSize: "0.78rem", whiteSpace: "nowrap" }}>
                      {formatTime(row.timestamp)}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}
