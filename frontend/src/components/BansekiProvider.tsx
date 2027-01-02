/*
 * BansekiProvider.tsx — Shared client state for Banseki's 4 routes:
 *   /         -> Overview (KPIs, recent activity, quick connect)
 *   /agent    -> Agent Chat (Groq via /mcp)
 *   /activity -> Audit log (SHA-256 integrity check) + HITL approvals
 *   /sandbox  -> Read-only DB tables, Threat Memory, Tool Pins, and Active Policy
 */

import { useLocation, useNavigate } from "react-router-dom";
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  type ApiError,
  getStoredApiKey,
  resetSandbox,
  setStoredApiKey,
  simulateAuditTamper,
  toggleKillSwitch,
  verifyAuditChain,
} from "@/api";
import { useDashboard } from "@/hooks/useDashboard";
import type { AuditLogEntry, RiskTone, TabId, ThemeMode } from "@/types";

const THEME_STORAGE_KEY = "banseki_theme";

interface ActionBusy {
  verify: boolean;
  kill: boolean;
  reset: boolean;
  tamper: boolean;
}

interface ToastState {
  message: string;
  tone: RiskTone;
}

export interface BansekiContextValue {
  theme: ThemeMode;
  toggleTheme: () => void;
  activeTab: TabId;
  activitySection: "audit" | "approvals";
  navigate: (tab: TabId) => void;
  apiKey: string;
  authBanner: string;
  setAuthBanner: (msg: string) => void;
  selectedLog: AuditLogEntry | null;
  setSelectedLog: (log: AuditLogEntry | null) => void;
  actionBusy: ActionBusy;
  toast: ToastState | null;
  notify: (message: string, tone?: RiskTone) => void;
  dash: ReturnType<typeof useDashboard>;
  handleVerifyChain: () => Promise<void>;
  handleToggleKillSwitch: (next: boolean) => Promise<void>;
  handleReset: () => Promise<void>;
  handleSimulateTamper: () => Promise<void>;
  handleSaveApiKey: (nextKey: string) => Promise<void>;
}

const BansekiContext = createContext<BansekiContextValue | null>(null);

function pathToTab(pathname: string, activitySection: "audit" | "approvals"): TabId {
  if (pathname.startsWith("/agent")) return "agent";
  if (pathname.startsWith("/sandbox")) return "sandbox";
  if (pathname.startsWith("/activity")) return activitySection;
  return "overview";
}

function tabToPath(tab: TabId): string {
  switch (tab) {
    case "agent":
      return "/agent";
    case "sandbox":
      return "/sandbox";
    case "approvals":
      return "/activity?tab=approvals";
    case "audit":
      return "/activity";
    default:
      return "/";
  }
}

function readInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "dark" || saved === "light") return saved;
  } catch {
    /* ignore storage errors */
  }
  return "dark";
}

export function BansekiProvider({ children }: { children: ReactNode }) {
  const routerNavigate = useNavigate();
  const { pathname, search } = useLocation();

  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [apiKey, setApiKey] = useState<string>(() => getStoredApiKey());
  const [authBanner, setAuthBanner] = useState<string>("");
  const [selectedLog, setSelectedLog] = useState<AuditLogEntry | null>(null);
  const [actionBusy, setActionBusy] = useState<ActionBusy>({
    verify: false,
    kill: false,
    reset: false,
    tamper: false,
  });
  const [toast, setToast] = useState<ToastState | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const activitySection: "audit" | "approvals" = useMemo(() => {
    const params = new URLSearchParams(search);
    return params.get("tab") === "approvals" ? "approvals" : "audit";
  }, [search]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      /* ignore storage errors */
    }
  }, [theme]);

  useEffect(
    () => () => {
      if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    },
    [],
  );

  const notify = useCallback((message: string, tone: RiskTone = "emerald") => {
    setToast({ message, tone });
    if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
      toastTimerRef.current = null;
    }, 3000);
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === "light" ? "dark" : "light"));
  }, []);

  const activeTab = useMemo(
    () => pathToTab(pathname, activitySection),
    [pathname, activitySection],
  );

  const navigate = useCallback(
    (tab: TabId) => {
      routerNavigate(tabToPath(tab));
    },
    [routerNavigate],
  );

  const dash = useDashboard({ onAuthError: setAuthBanner });
  const { syncDashboard } = dash;

  // Auto-reconnect when offline and refresh when tab regains focus.
  useEffect(() => {
    const timer =
      dash.status?.status === "offline"
        ? window.setInterval(() => {
            if (document.visibilityState === "visible") void syncDashboard();
          }, 2500)
        : null;
    const onVisible = () => {
      if (document.visibilityState === "visible") void syncDashboard();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      if (timer !== null) window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [dash.status?.status, syncDashboard]);

  const runAction = useCallback(
    async <T,>(
      key: keyof ActionBusy,
      fn: () => Promise<T>,
      onSuccess?: (res: T) => void | Promise<void>,
    ) => {
      setActionBusy((b) => ({ ...b, [key]: true }));
      try {
        const res = await fn();
        await onSuccess?.(res);
      } catch (err) {
        const apiErr = err as ApiError;
        if (apiErr.status === 401) setAuthBanner(apiErr.message);
        notify(apiErr.message || "Action failed", "crimson");
      } finally {
        setActionBusy((b) => ({ ...b, [key]: false }));
      }
    },
    [notify],
  );

  const handleVerifyChain = useCallback(
    () =>
      runAction("verify", verifyAuditChain, async (res) => {
        dash.setChainResult(res);
        await dash.syncDashboard({ force: true, includeChain: false });
        const ids = res.tampered_ids?.length
          ? res.tampered_ids.map((id) => `#${id}`).join(", ")
          : `#${res.broken_id}`;
        notify(
          res.valid
            ? `Audit chain intact (${res.total_logs} records)`
            : `Integrity mismatch at ${ids}`,
          res.valid ? "emerald" : "crimson",
        );
      }),
    [dash, notify, runAction],
  );

  const handleToggleKillSwitch = useCallback(
    (next: boolean) =>
      runAction("kill", () => toggleKillSwitch(next), async (updated) => {
        dash.setStatus(updated);
        notify(
          updated.killed ? "Kill switch enabled — all tool calls paused" : "Gateway resumed",
          updated.killed ? "crimson" : "emerald",
        );
        await dash.refreshAll();
      }),
    [dash, notify, runAction],
  );

  const handleReset = useCallback(
    () =>
      runAction("reset", resetSandbox, async () => {
        setSelectedLog(null);
        dash.clearLocalDashboard();
        await dash.refreshAll();
        notify("Logs and sandbox tables cleared", "emerald");
      }),
    [dash, notify, runAction],
  );

  const handleSimulateTamper = useCallback(
    () =>
      runAction("tamper", simulateAuditTamper, async (res) => {
        await dash.syncDashboard({ force: true, includeChain: false });
        notify(res.message, "amber");
      }),
    [dash, notify, runAction],
  );

  const handleSaveApiKey = useCallback(
    async (nextKey: string) => {
      const saved = setStoredApiKey(nextKey);
      setApiKey(saved);
      setAuthBanner("");
      notify(saved ? "API key saved for this session" : "API key cleared", "emerald");
      await dash.refreshAll();
    },
    [dash, notify],
  );

  const value = useMemo<BansekiContextValue>(
    () => ({
      theme,
      toggleTheme,
      activeTab,
      activitySection,
      navigate,
      apiKey,
      authBanner,
      setAuthBanner,
      selectedLog,
      setSelectedLog,
      actionBusy,
      toast,
      notify,
      dash,
      handleVerifyChain,
      handleToggleKillSwitch,
      handleReset,
      handleSimulateTamper,
      handleSaveApiKey,
    }),
    [
      theme,
      toggleTheme,
      activeTab,
      activitySection,
      navigate,
      apiKey,
      authBanner,
      selectedLog,
      actionBusy,
      toast,
      notify,
      dash,
      handleVerifyChain,
      handleToggleKillSwitch,
      handleReset,
      handleSimulateTamper,
      handleSaveApiKey,
    ],
  );

  return <BansekiContext.Provider value={value}>{children}</BansekiContext.Provider>;
}

// oxlint-disable-next-line react/only-export-components
export function useBanseki(): BansekiContextValue {
  const ctx = useContext(BansekiContext);
  if (!ctx) throw new Error("useBanseki must be used inside <BansekiProvider>");
  return ctx;
}
