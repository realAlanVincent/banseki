/*
 * RouteClients.tsx — Thin route wrappers for Banseki's 5 pages:
 *   /         -> Overview (KPIs, recent activity, quick connect)
 *   /agent    -> Agent Chat (Groq via /mcp)
 *   /activity -> Audit Log + Approvals
 *   /sandbox  -> Sandbox DB, Threat Memory, Tool Pins & Active Policy
 */

import { useBanseki } from "@/components/BansekiProvider";
import AgentPage from "@/views/AgentPage";
import ApprovalsPage from "@/views/ApprovalsPage";
import AuditLogPage from "@/views/AuditLogPage";
import OverviewPage from "@/views/OverviewPage";
import SandboxPage from "@/views/SandboxPage";

export function OverviewClient() {
  const { dash, notify, navigate, setSelectedLog } = useBanseki();
  return (
    <OverviewPage
      stats={dash.stats}
      recentLogs={dash.recentLogs}
      status={dash.status}
      chainResult={dash.chainResult}
      loading={dash.loading}
      onRefresh={dash.refreshAll}
      onNotify={notify}
      onNavigate={navigate}
      onSelectLog={setSelectedLog}
    />
  );
}

export function AgentClient() {
  const { dash, notify, navigate } = useBanseki();
  return (
    <AgentPage
      status={dash.status}
      refreshKey={dash.refreshKey}
      onAfterRun={dash.refreshAll}
      onNavigate={navigate}
      onNotify={notify}
    />
  );
}

export function SandboxClient() {
  const { notify, dash } = useBanseki();
  return <SandboxPage onNotify={notify} refreshKey={dash.refreshKey} />;
}

export function ActivityClient() {
  const {
    activitySection,
    navigate,
    dash,
    actionBusy,
    handleVerifyChain,
    handleSimulateTamper,
    handleReset,
    setSelectedLog,
    notify,
  } = useBanseki();

  return (
    <div style={{ display: "grid", gap: "18px" }}>
      <div className="underline-tabs" role="tablist" aria-label="Activity sections">
        <button
          type="button"
          role="tab"
          aria-selected={activitySection === "audit"}
          className={`underline-tab ${activitySection === "audit" ? "active" : ""}`}
          onClick={() => navigate("audit")}
        >
          Audit Log ({dash.stats?.total_logs ?? dash.logs.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activitySection === "approvals"}
          className={`underline-tab ${activitySection === "approvals" ? "active" : ""}`}
          onClick={() => navigate("approvals")}
        >
          Approvals
          {(dash.stats?.pending_approvals ?? 0) > 0 && (
            <span className="topnav-badge">{dash.stats?.pending_approvals}</span>
          )}
        </button>
      </div>

      {activitySection === "approvals" ? (
        <ApprovalsPage
          approvals={dash.approvals}
          statusFilter={dash.approvalFilter}
          onChangeFilter={dash.setApprovalFilter}
          loading={dash.loading}
          mlModel={dash.status?.ml_model}
          onRefresh={dash.refreshAll}
          onNotify={notify}
        />
      ) : (
        <AuditLogPage
          logs={dash.logs}
          loading={dash.loading}
          filters={dash.filters}
          onChangeFilters={dash.setFilters}
          chainResult={dash.chainResult}
          verifying={actionBusy.verify}
          tampering={actionBusy.tamper}
          resetting={actionBusy.reset}
          onRefresh={dash.refreshAll}
          onVerifyChain={handleVerifyChain}
          onSimulateTamper={handleSimulateTamper}
          onReset={handleReset}
          onSelectLog={setSelectedLog}
        />
      )}
    </div>
  );
}
