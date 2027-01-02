import type { ReactNode } from "react";
import { useBanseki } from "./BansekiProvider";
import LogModal from "./LogModal";
import StatusBanners from "./StatusBanners";
import TopNav from "./TopNav";

export default function AppShell({ children }: { children: ReactNode }) {
  const {
    theme,
    toggleTheme,
    activeTab,
    navigate,
    apiKey,
    authBanner,
    setAuthBanner,
    selectedLog,
    setSelectedLog,
    actionBusy,
    toast,
    dash,
    handleVerifyChain,
    handleToggleKillSwitch,
    handleSaveApiKey,
  } = useBanseki();

  return (
    <div className="app-shell">
      <div className="ambient-sky" aria-hidden="true">
        <span className="sky-orb sky-orb-violet" />
        <span className="sky-orb sky-orb-peach" />
        <span className="sky-orb sky-orb-sky" />
        <span className="sky-star sky-star-1" />
        <span className="sky-star sky-star-2" />
        <span className="sky-star sky-star-3" />
      </div>
      <TopNav
        activeTab={activeTab}
        onSelectTab={navigate}
        stats={dash.stats}
        theme={theme}
        onToggleTheme={toggleTheme}
        status={dash.status}
        chainResult={dash.chainResult}
        verifying={actionBusy.verify}
        refreshing={dash.loading}
        killUpdating={actionBusy.kill}
        apiKey={apiKey}
        authError={Boolean(authBanner)}
        onRefresh={dash.refreshAll}
        onVerifyChain={handleVerifyChain}
        onToggleKillSwitch={handleToggleKillSwitch}
        onSaveApiKey={handleSaveApiKey}
      />
      <main className="main-content">
        <StatusBanners
          status={dash.status}
          authBanner={authBanner}
          killBusy={actionBusy.kill}
          onResumeGateway={() => handleToggleKillSwitch(false)}
          onRefresh={dash.refreshAll}
          onDismissAuth={() => setAuthBanner("")}
        />
        <div key={activeTab} className="page-stage">
          {children}
        </div>
      </main>
      <LogModal
        entry={selectedLog}
        chainResult={dash.chainResult}
        mlModel={dash.status?.ml_model}
        onClose={() => setSelectedLog(null)}
      />
      {toast && (
        <div className={`toast toast-${toast.tone}`} role="status">
          {toast.message}
        </div>
      )}
    </div>
  );
}
