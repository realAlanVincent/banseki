/*
 * PinnedToolsTable.tsx — SHA-256 tool pinning for built-in MCP tools with live Rug-Pull simulation.
 */

import { ShieldAlert, ShieldCheck, Zap } from "lucide-react";
import { Badge } from "@/components/Badge";
import type { BadgeTone, PinnedToolEntry } from "@/types";
import { shortHash } from "@/utils";

interface PinnedToolsTableProps {
  pins: PinnedToolEntry[];
  busyId: string | null;
  onApprovePin: (pin: PinnedToolEntry) => void;
  onSimulateRugPull: (pin: PinnedToolEntry) => void;
}

function pinTone(status: string): BadgeTone {
  if (status === "APPROVED") return "emerald";
  if (status === "RUG_PULL") return "crimson";
  if (status === "QUARANTINED") return "amber";
  return "slate";
}

export default function PinnedToolsTable({
  pins,
  busyId,
  onApprovePin,
  onSimulateRugPull,
}: PinnedToolsTableProps) {
  const flaggedCount = pins.filter((p) => p.status === "QUARANTINED" || p.status === "RUG_PULL").length;

  return (
    <section className="panel" style={{ padding: "20px 24px", display: "grid", gap: "12px" }}>
      <div style={{ display: "grid", gap: "2px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          {flaggedCount > 0 ? (
            <ShieldAlert size={16} style={{ color: "var(--crimson)" }} />
          ) : (
            <ShieldCheck size={16} style={{ color: "var(--emerald)" }} />
          )}
          <h2 style={{ fontSize: "0.95rem", margin: 0 }}>
            SHA-256 Pinned Tools ({pins.length})
          </h2>
          {flaggedCount > 0 && <Badge tone="crimson">{flaggedCount} blocked</Badge>}
        </div>
        <span className="subtle" style={{ fontSize: "0.78rem" }}>
          Banseki hashes each tool schema on discovery. If a tool definition changes silently, calls are blocked until re-pinned.
        </span>
      </div>

      {flaggedCount > 0 && (
        <div className="banner banner-crimson" role="alert">
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <ShieldAlert size={15} />
            <span>
              <strong>Rug-pull / tampering detected.</strong> Flagged tool calls are blocked across{" "}
              <strong>Agent Chat</strong> and <code className="mono">/mcp</code> until you click{" "}
              <strong>Approve &amp; Re-pin</strong>.
            </span>
          </div>
        </div>
      )}

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Server</th>
              <th>Tool</th>
              <th>Status</th>
              <th>SHA-256</th>
              <th>Risk</th>
              <th>Reason</th>
              <th style={{ textAlign: "right" }}>Action</th>
            </tr>
          </thead>
          <tbody>
            {pins.length === 0 ? (
              <tr>
                <td colSpan={7} className="subtle" style={{ textAlign: "center", padding: "18px" }}>
                  No pinned tools found.
                </td>
              </tr>
            ) : (
              pins.map((pin) => {
                const rowKey = `${pin.server_id}:${pin.tool_name}`;
                const isBusy = busyId === `pin:${rowKey}` || busyId === `rug:${rowKey}`;
                return (
                  <tr key={rowKey} className={pin.status !== "APPROVED" ? "row-tampered" : undefined}>
                    <td className="mono">{pin.server_id}</td>
                    <td className="mono"><strong>{pin.tool_name}</strong></td>
                    <td><Badge tone={pinTone(pin.status)}>{pin.status}</Badge></td>
                    <td className="mono subtle" style={{ whiteSpace: "nowrap" }}>{shortHash(pin.schema_hash)}</td>
                    <td className="mono">{pin.risk_score}</td>
                    <td style={{ maxWidth: "340px", fontSize: "0.8rem" }}>{pin.reason}</td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      {pin.status !== "APPROVED" ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          style={{ whiteSpace: "nowrap", padding: "5px 11px", fontSize: "0.76rem" }}
                          onClick={() => onApprovePin(pin)}
                          disabled={isBusy}
                        >
                          Approve &amp; Re-pin
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ whiteSpace: "nowrap", padding: "5px 10px", fontSize: "0.75rem" }}
                          onClick={() => onSimulateRugPull(pin)}
                          disabled={isBusy}
                          title="Mutate this tool's SHA-256 hash to test live rug-pull blocking"
                        >
                          <Zap size={12} />
                          <span>Simulate Rug-Pull</span>
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
