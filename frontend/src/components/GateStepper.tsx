/*
 * GateStepper.tsx — Compact 5-gate horizontal pipeline indicator for tool event cards.
 */

import { CheckCircle2, Clock, Link2, MinusCircle, XCircle } from "lucide-react";
import type { Decision } from "../types";

type GateState = "pass" | "block" | "pause" | "skip";

interface GateDef {
  label: string;
  layers: readonly string[];
}

const GATES: readonly GateDef[] = [
  { label: "Kill Switch", layers: ["kill_switch", "rate_limit"] },
  { label: "Regex & Guard", layers: ["deterministic_regex", "mcp_guard"] },
  { label: "Local AI", layers: ["hybrid_ai", "pii_scanner"] },
  { label: "SQL & Policy", layers: ["sql_ast", "tool_policy", "session_taint", "hitl_grant", "hitl_review"] },
];

interface GateStepperProps {
  decision: Decision;
  layer: string;
  auditId: number | null;
}

export default function GateStepper({ decision, layer, auditId }: GateStepperProps) {
  const normLayer = (layer || "").trim().toLowerCase();
  const isAllowed = decision === "ALLOWED" || decision === "APPROVED";
  const matchedIdx = isAllowed
    ? -1
    : GATES.findIndex((g) => g.layers.includes(normLayer));
  const triggerIdx = isAllowed ? -1 : (matchedIdx === -1 ? 3 : matchedIdx);

  const gateStates: GateState[] = GATES.map((_, idx) => {
    if (isAllowed) return "pass";
    if (idx < triggerIdx) return "pass";
    if (idx === triggerIdx) return decision === "REQUIRE_APPROVAL" ? "pause" : "block";
    return "skip";
  });

  const auditState: GateState = auditId != null ? "pass" : isAllowed ? "pass" : "skip";

  function renderIcon(state: GateState, isAudit = false) {
    if (isAudit && state === "pass") return <Link2 size={11} aria-hidden="true" />;
    if (state === "pass") return <CheckCircle2 size={11} aria-hidden="true" />;
    if (state === "block") return <XCircle size={11} aria-hidden="true" />;
    if (state === "pause") return <Clock size={11} aria-hidden="true" />;
    return <MinusCircle size={11} aria-hidden="true" />;
  }

  return (
    <div className="gate-stepper" aria-label="5-gate firewall path">
      {GATES.map((gate, idx) => {
        const state = gateStates[idx];
        return (
          <div key={gate.label} className="gate-step">
            <span className={`gate-node ${state}`}>
              {renderIcon(state)}
              <span>{gate.label}</span>
            </span>
            <span className={`gate-connector ${state === "pass" ? "pass" : ""}`} aria-hidden="true" />
          </div>
        );
      })}
      <span className={`gate-node ${auditState}`}>
        {renderIcon(auditState, true)}
        <span>{auditId != null ? `Audit #${auditId}` : "Audit Chain"}</span>
      </span>
    </div>
  );
}
