/*
 * LogModal.tsx — Clean inspection modal for a single audit record.
 * Shows verdict, risk breakdown, full SHA-256 chain link, prompt, SQL, and payload.
 */

import { ArrowDown, X } from "lucide-react";
import { useEffect } from "react";
import type { AuditLogEntry, AuditVerifyResult, BadgeTone } from "../types";
import { formatTime, layerLabel, prettyJson, riskTone, statusTone } from "../utils";
import { Badge, CopyButton, RiskMeter } from "./Badge";

interface LogModalProps {
  entry: AuditLogEntry | null;
  chainResult: AuditVerifyResult | null;
  mlModel?: string | null;
  onClose: () => void;
}

export default function LogModal({ entry, chainResult, mlModel = null, onClose }: LogModalProps) {
  useEffect(() => {
    if (!entry) return undefined;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [entry, onClose]);

  if (!entry) return null;

  const broken = Boolean(chainResult && !chainResult.valid);
  const brokenId = chainResult?.broken_id ?? null;
  const tamperedIds = chainResult?.tampered_ids ?? (brokenId !== null ? [brokenId] : []);
  const isTampered = broken && tamperedIds.includes(entry.id);
  const isDownstream = broken && !isTampered && brokenId !== null && entry.id > brokenId;
  const chainTone: BadgeTone = !chainResult
    ? "slate"
    : isTampered
      ? "crimson"
      : isDownstream
        ? "amber"
        : "emerald";
  const chainLabel = !chainResult
    ? "Unchecked"
    : isTampered
      ? "Hash Mismatch"
      : isDownstream
        ? "Downstream Invalid"
        : "Intact";

  return (
    <div className="modal-backdrop" onClick={onClose} role="presentation">
      <div
        className="modal-card"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-label={`Audit record #${entry.id}`}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <strong className="mono" style={{ fontSize: "1rem" }}>#{entry.id}</strong>
            <Badge tone={statusTone(entry.decision)}>{entry.decision}</Badge>
            <Badge tone={chainTone}>{chainLabel}</Badge>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose} aria-label="Close modal">
            <X size={15} />
          </button>
        </div>

        <div
          className="verdict-card"
          style={{ gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", fontSize: "0.82rem" }}
        >
          <div style={{ minWidth: 0 }}>
            <div className="field-label">Time</div>
            <div className="mono">{formatTime(entry.timestamp)}</div>
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="field-label">Tool</div>
            <div className="mono" style={{ overflowWrap: "anywhere" }}>{entry.protocol} · {entry.tool_name}</div>
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="field-label">Rule</div>
            <div className="mono" style={{ overflowWrap: "anywhere" }}>{entry.rule_triggered}</div>
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="field-label">Latency</div>
            <div className="mono">{Number(entry.latency_ms ?? 0).toFixed(1)} ms</div>
          </div>
          <div>
            <div className="field-label">Layer</div>
            <div><Badge tone="blue">{layerLabel(entry.detection_layer)}</Badge></div>
          </div>
          <div>
            <div className="field-label">Risk</div>
            <div><Badge tone={riskTone(entry.risk_score)}>{entry.risk_score ?? 0}/100</Badge></div>
          </div>
        </div>

        <div className="verdict-card">
          <span className="field-label">Risk Breakdown</span>
          <RiskMeter score={entry.risk_score ?? 0} breakdown={entry.risk_breakdown} mlModel={mlModel} />
        </div>

        <div style={{ display: "grid", gap: "6px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span className="field-label">SHA-256 Chain Link</span>
            <CopyButton text={entry.curr_hash} label="Copy hash" />
          </div>
          <div className="code-box" style={{ display: "grid", gap: "4px", fontSize: "0.75rem" }}>
            <div><span className="subtle">prev:</span> {entry.prev_hash}</div>
            <div className="subtle" style={{ display: "flex", alignItems: "center", gap: "4px" }}>
              <ArrowDown size={12} /> links into #{entry.id}
            </div>
            <div><span className="subtle">curr:</span> {entry.curr_hash}</div>
          </div>
        </div>

        <div style={{ display: "grid", gap: "5px" }}>
          <span className="field-label">Prompt / Input</span>
          <pre className="code-box">{entry.user_prompt || "(empty)"}</pre>
        </div>

        {entry.generated_sql && (
          <div style={{ display: "grid", gap: "5px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="field-label">SQL</span>
              <CopyButton text={entry.generated_sql} label="Copy SQL" />
            </div>
            <pre className="code-box">{entry.generated_sql}</pre>
          </div>
        )}

        {entry.request_payload && (
          <div style={{ display: "grid", gap: "5px" }}>
            <span className="field-label">Payload</span>
            <pre className="code-box">{prettyJson(entry.request_payload)}</pre>
          </div>
        )}
      </div>
    </div>
  );
}
