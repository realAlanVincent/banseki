/*
 * TopNav.tsx — Calm single-row navigation bar.
 *
 * Left:  Banseki logo + 4 clear routes (Overview, Agent, Activity, Sandbox)
 * Right: Status popover, Light/Dark toggle, Kill Switch
 */

import {
  ChevronDown,
  KeyRound,
  Moon,
  Power,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { Link } from "react-router-dom";
import { type FormEvent, useEffect, useRef, useState } from "react";
import type { AuditVerifyResult, BadgeTone, StatsData, StatusData, TabId, ThemeMode } from "../types";
import { Badge, BansekiLogo } from "./Badge";

interface TopNavProps {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  stats: StatsData | null;
  theme: ThemeMode;
  onToggleTheme: () => void;
  status: StatusData | null;
  chainResult: AuditVerifyResult | null;
  verifying: boolean;
  refreshing: boolean;
  killUpdating: boolean;
  apiKey: string;
  authError?: boolean;
  onRefresh: () => void;
  onVerifyChain: () => void;
  onToggleKillSwitch: (next: boolean) => void;
  onSaveApiKey: (nextKey: string) => void;
}

export default function TopNav({
  activeTab,
  onSelectTab,
  stats,
  theme,
  onToggleTheme,
  status,
  chainResult,
  verifying,
  refreshing,
  killUpdating,
  apiKey,
  authError = false,
  onRefresh,
  onVerifyChain,
  onToggleKillSwitch,
  onSaveApiKey,
}: TopNavProps) {
  const [statusOpen, setStatusOpen] = useState(false);
  const [showKeyForm, setShowKeyForm] = useState(false);
  const [draftKey, setDraftKey] = useState(apiKey || "");
  const anchorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!statusOpen) return undefined;
    const onPointerDown = (e: MouseEvent) => {
      if (anchorRef.current && !anchorRef.current.contains(e.target as Node)) {
        setStatusOpen(false);
        setShowKeyForm(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setStatusOpen(false);
        setShowKeyForm(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [statusOpen]);

  function handleSaveKey(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    onSaveApiKey(draftKey);
    setShowKeyForm(false);
  }

  const online = status?.status === "ok";
  const killed = Boolean(status?.killed);
  const pendingCount = stats?.pending_approvals ?? 0;

  const needsAuth = authError;
  const dotClass = needsAuth ? "amber" : !online ? "" : killed ? "crimson" : "emerald";
  const healthTone: BadgeTone = needsAuth ? "amber" : !online ? "slate" : killed ? "crimson" : "emerald";
  const healthLabel = needsAuth
    ? "Auth Required"
    : status === null
      ? "Connecting"
      : !online
        ? "Offline"
        : killed
          ? "Paused"
          : "Protected";
  const chainBroken = Boolean(chainResult && !chainResult.valid);
  const chainLabel = verifying
    ? "Checking..."
    : !chainResult
      ? "Unchecked"
      : chainResult.valid
        ? `Intact (${chainResult.total_logs})`
        : "Mismatch";

  const navTabs: { id: TabId; href: string; label: string; active: boolean; badge?: number }[] = [
    { id: "overview", href: "/", label: "Overview", active: activeTab === "overview" },
    { id: "agent", href: "/agent", label: "Agent", active: activeTab === "agent" },
    {
      id: "audit",
      href: "/activity",
      label: "Activity",
      active: activeTab === "audit" || activeTab === "approvals",
      badge: pendingCount > 0 ? pendingCount : undefined,
    },
    { id: "sandbox", href: "/sandbox", label: "Sandbox", active: activeTab === "sandbox" },
  ];

  return (
    <header className="topnav" role="banner">
      <div className="topnav-inner">
        <div className="topnav-left">
          <Link to="/" className="topnav-brand" aria-label="Banseki overview">
            <BansekiLogo size={26} />
            <span className="brand-name">banseki</span>
          </Link>

          <nav className="topnav-links" aria-label="Main navigation">
            {navTabs.map((tab) => (
              <Link
                key={tab.id}
                to={tab.href}
                className={`topnav-link ${tab.active ? "active" : ""}`}
                aria-current={tab.active ? "page" : undefined}
                onClick={() => {
                  if (tab.id === "audit") onSelectTab("audit");
                }}
              >
                <span>{tab.label}</span>
                {tab.badge !== undefined && <span className="topnav-badge">{tab.badge}</span>}
              </Link>
            ))}
          </nav>
        </div>

        <div className="topnav-actions">
          <div className="popover-anchor" ref={anchorRef}>
            <button
              type="button"
              className="status-pill"
              aria-expanded={statusOpen}
              aria-haspopup="dialog"
              onClick={() => setStatusOpen((v) => !v)}
              title="Gateway health, audit check & API key"
            >
              <span className={`status-dot ${dotClass}`} />
              <span>{healthLabel}</span>
              <ChevronDown size={12} className="subtle" />
            </button>

            {statusOpen && (
              <div className="topbar-popover" role="dialog" aria-label="Gateway runtime status">
                <div className="popover-title">
                  <span>Gateway Status</span>
                  <Badge tone={healthTone}>{healthLabel}</Badge>
                </div>

                <div className="popover-row">
                  <span className="popover-label">ML Model</span>
                  <span className="popover-val">{status?.ml_model || "bguard"}</span>
                </div>
                <div className="popover-row">
                  <span className="popover-label">Runtime</span>
                  <span className="popover-val">{status?.ml_device || "CPU"}</span>
                </div>
                <div className="popover-row">
                  <span className="popover-label">Database</span>
                  <span className="popover-val">{status?.database_backend || "postgresql"}</span>
                </div>
                <div className="popover-row">
                  <span className="popover-label">Audit Chain</span>
                  <span className="popover-val" style={{ color: chainBroken ? "var(--crimson)" : undefined }}>
                    {chainLabel}
                  </span>
                </div>

                <div className="popover-divider" />

                <div className="popover-actions-row">
                  <button
                    type="button"
                    className="btn btn-sm"
                    style={{ flex: 1 }}
                    onClick={onVerifyChain}
                    disabled={verifying}
                  >
                    {chainBroken ? <ShieldAlert size={13} /> : <ShieldCheck size={13} />}
                    <span>Verify</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={onRefresh}
                    disabled={refreshing}
                    title="Refresh data"
                  >
                    <RefreshCw size={13} className={refreshing ? "spin-icon" : ""} />
                  </button>
                  <button
                    type="button"
                    className={`btn btn-sm ${apiKey ? "btn-active-key" : ""}`}
                    onClick={() => {
                      setDraftKey(apiKey || "");
                      setShowKeyForm((v) => !v);
                    }}
                    title="Session API key"
                  >
                    <KeyRound size={13} />
                  </button>
                </div>

                {showKeyForm && (
                  <form onSubmit={handleSaveKey} style={{ display: "grid", gap: "8px", marginTop: "4px" }}>
                    <input
                      id="topnav-api-key"
                      name="api_key"
                      className="input mono"
                      type="password"
                      autoComplete="off"
                      placeholder={status?.auth_required ? "Required X-API-Key..." : "Optional X-API-Key..."}
                      value={draftKey}
                      onChange={(e) => setDraftKey(e.target.value)}
                    />
                    <div style={{ display: "flex", justifyContent: "flex-end", gap: "6px" }}>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setDraftKey("");
                          onSaveApiKey("");
                          setShowKeyForm(false);
                        }}
                      >
                        Clear
                      </button>
                      <button type="submit" className="btn btn-sm btn-primary">
                        Save
                      </button>
                    </div>
                  </form>
                )}
              </div>
            )}
          </div>

          <button
            type="button"
            className="icon-pill"
            onClick={onToggleTheme}
            title={theme === "light" ? "Dark mode" : "Light mode"}
            aria-label={theme === "light" ? "Switch to dark mode" : "Switch to light mode"}
          >
            {theme === "light" ? <Moon size={14} /> : <Sun size={14} />}
          </button>

          <button
            type="button"
            className={`btn btn-sm ${killed ? "btn-emerald" : "btn-crimson"}`}
            style={{ borderRadius: "999px", height: "32px", padding: "0 11px" }}
            onClick={() => onToggleKillSwitch(!killed)}
            disabled={killUpdating}
            title={killed ? "Resume gateway" : "Emergency stop all AI tool calls"}
            aria-label={killed ? "Resume gateway" : "Kill Switch"}
          >
            <Power size={13} />
            <span>{killed ? "Resume" : "Kill Switch"}</span>
          </button>
        </div>
      </div>
    </header>
  );
}
