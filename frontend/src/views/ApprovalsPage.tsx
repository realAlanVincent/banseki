/*
 * ApprovalsPage.tsx — Human-in-the-loop review queue for paused risky actions.
 */

import { CheckCircle2, FileCheck2, Play, RefreshCw, XCircle } from "lucide-react";
import { useState } from "react";
import { type ApiError, approveRequest, denyRequest, executeApproval } from "../api";
import { Badge, CopyButton, RiskMeter } from "../components/Badge";
import type { ApprovalEntry, NotifyFn } from "../types";
import { formatTime, riskTone, safeJsonParse, shortHash, statusTone } from "../utils";

const TABS = ["PENDING", "APPROVED", "DENIED", "CONSUMED", "ALL"] as const;

interface ToolPayload {
  to?: string;
  recipient?: string;
  subject?: string;
  body?: string;
}

function parsePayload(raw: string | null | undefined): ToolPayload {
  return safeJsonParse<ToolPayload>(raw, {});
}

interface ApprovalsPageProps {
  approvals: ApprovalEntry[];
  statusFilter: string;
  onChangeFilter: (tab: string) => void;
  loading: boolean;
  mlModel?: string | null;
  onRefresh: () => Promise<void> | void;
  onNotify: NotifyFn;
}

export default function ApprovalsPage({
  approvals,
  statusFilter,
  onChangeFilter,
  loading,
  mlModel = null,
  onRefresh,
  onNotify,
}: ApprovalsPageProps) {
  const [notes, setNotes] = useState<Record<number, string>>({});
  const [busyId, setBusyId] = useState<number | null>(null);

  async function decide(id: number, action: "run" | "approve" | "deny") {
    setBusyId(id);
    try {
      const note = notes[id] || "";
      if (action === "run") {
        const res = await executeApproval(id, note);
        onNotify(res.message || `Executed #${id}`, res.decision === "ALLOWED" ? "emerald" : "crimson");
      } else if (action === "approve") {
        await approveRequest(id, note);
        onNotify(`Approved #${id} (ready for single-use execution)`, "emerald");
      } else {
        await denyRequest(id, note);
        onNotify(`Denied #${id}`, "crimson");
      }
      setNotes((prev) => ({ ...prev, [id]: "" }));
      await onRefresh();
    } catch (err) {
      const apiErr = err as ApiError;
      onNotify(apiErr.message || `Failed to ${action} #${id}`, "crimson");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Approvals</h1>
          <p className="page-sub">
            Review paused high-impact actions bound to a single-use SHA-256 fingerprint.
          </p>
        </div>
        <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={loading}>
          <RefreshCw size={13} className={loading ? "spin-icon" : ""} />
          <span>Refresh</span>
        </button>
      </div>

      <div>
        <div className="segmented" role="tablist" aria-label="Approval status tabs">
          {TABS.map((tab) => (
            <button
              key={tab}
              type="button"
              role="tab"
              aria-selected={statusFilter === tab}
              className={`seg-btn ${statusFilter === tab ? "active" : ""}`}
              onClick={() => onChangeFilter(tab)}
            >
              {tab[0] + tab.slice(1).toLowerCase()}
            </button>
          ))}
        </div>
      </div>

      {approvals.length === 0 ? (
        <div className="panel empty-box">
          <FileCheck2 size={24} />
          <strong style={{ color: "var(--text-secondary)", fontWeight: 500 }}>
            No {statusFilter === "ALL" ? "" : statusFilter.toLowerCase()} approvals
          </strong>
          <span style={{ fontSize: "0.82rem" }}>
            Risky actions like sending emails or SQL updates pause here for review.
          </span>
        </div>
      ) : (
        <div style={{ display: "grid", gap: "12px" }}>
          {approvals.map((item) => {
            const accentClass =
              item.status === "PENDING"
                ? "accent-amber"
                : item.status === "DENIED"
                  ? "accent-crimson"
                  : "accent-emerald";
            return (
              <article
                key={item.id}
                className={`panel ${accentClass}`}
                style={{ display: "grid", gap: "12px", opacity: busyId === item.id ? 0.65 : 1 }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                    <strong className="mono">#{item.id}</strong>
                    <Badge tone={statusTone(item.status)}>{item.status}</Badge>
                    <Badge tone={riskTone(item.risk_score)}>Risk {item.risk_score ?? 0}</Badge>
                    <span className="mono muted" style={{ fontSize: "0.82rem" }}>{item.tool_name}</span>
                    <span className="mono subtle" style={{ fontSize: "0.78rem" }}>{item.rule_triggered}</span>
                  </div>
                  <span className="subtle" style={{ fontSize: "0.78rem" }}>{formatTime(item.created_at)}</span>
                </div>

                {(item.user_prompt || item.reason) && (
                  <div style={{ display: "grid", gap: "2px", fontSize: "0.86rem" }}>
                    {item.user_prompt && <div><strong>Prompt:</strong> {item.user_prompt}</div>}
                    {item.reason && <div className="muted">{item.reason}</div>}
                  </div>
                )}

                <RiskMeter score={item.risk_score} breakdown={item.risk_breakdown} mlModel={mlModel} compact />

                {item.generated_sql && (
                  <div style={{ display: "grid", gap: "5px" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span className="field-label">Proposed SQL</span>
                      <CopyButton text={item.generated_sql} label="Copy SQL" />
                    </div>
                    <pre className="code-box">{item.generated_sql}</pre>
                  </div>
                )}

                {item.tool_name === "send_email" && (() => {
                  const email = parsePayload(item.request_payload);
                  return (
                    <div className="verdict-card" style={{ gap: "6px" }}>
                      <div style={{ fontSize: "0.84rem" }}>
                        <strong>To:</strong> <code className="mono">{email.to || email.recipient || "—"}</code>
                      </div>
                      <div style={{ fontSize: "0.84rem" }}>
                        <strong>Subject:</strong> {email.subject || "(No subject)"}
                      </div>
                      <pre className="code-box">{email.body || ""}</pre>
                    </div>
                  );
                })()}

                <div className="subtle" style={{ fontSize: "0.78rem", display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                  <span>Fingerprint:</span>
                  <code className="mono">{shortHash(item.request_fingerprint, 12)}</code>
                  {item.request_fingerprint && <CopyButton text={item.request_fingerprint} />}
                </div>

                {item.status === "PENDING" ? (
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                    <input
                      id={`note-${item.id}`}
                      name="note"
                      type="text"
                      className="input"
                      style={{ flex: "1 1 200px" }}
                      placeholder="Optional reviewer note..."
                      value={notes[item.id] ?? ""}
                      onChange={(e) => setNotes((prev) => ({ ...prev, [item.id]: e.target.value }))}
                      disabled={busyId === item.id}
                    />
                    <button type="button" className="btn btn-emerald" onClick={() => void decide(item.id, "run")} disabled={busyId === item.id}>
                      <Play size={13} />
                      <span>Approve &amp; Execute</span>
                    </button>
                    <button type="button" className="btn" onClick={() => void decide(item.id, "approve")} disabled={busyId === item.id}>
                      <CheckCircle2 size={13} />
                      <span>Approve</span>
                    </button>
                    <button type="button" className="btn btn-crimson" onClick={() => void decide(item.id, "deny")} disabled={busyId === item.id}>
                      <XCircle size={13} />
                      <span>Deny</span>
                    </button>
                  </div>
                ) : (
                  <div className="subtle" style={{ fontSize: "0.8rem", display: "flex", gap: "16px", flexWrap: "wrap", alignItems: "center" }}>
                    <span><strong>Note:</strong> {item.reviewer_note || "—"}</span>
                    <span><strong>Decided:</strong> {formatTime(item.decided_at)}</span>
                    {item.consumed_at && <span><strong>Executed:</strong> {formatTime(item.consumed_at)}</span>}
                    {item.status === "APPROVED" && (
                      <button type="button" className="btn btn-sm btn-emerald" onClick={() => void decide(item.id, "run")} disabled={busyId === item.id}>
                        <Play size={12} />
                        <span>Execute Now</span>
                      </button>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </>
  );
}
