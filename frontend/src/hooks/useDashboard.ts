/*
 * useDashboard.ts — Simple React hook managing Banseki's live dashboard data,
 * audit filters, approval status filter, and chain verification state.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { type ApiError, fetchDashboard, fetchRecentLogs } from "../api";
import type {
  ApprovalEntry,
  AuditFilters,
  AuditLogEntry,
  AuditVerifyResult,
  StatsData,
  StatusData,
} from "../types";

interface UseDashboardOptions {
  onAuthError: (message: string) => void;
}

export function useDashboard({ onAuthError }: UseDashboardOptions) {
  const [status, setStatus] = useState<StatusData | null>(null);
  const [stats, setStats] = useState<StatsData | null>(null);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [recentLogs, setRecentLogs] = useState<AuditLogEntry[]>([]);
  const [approvals, setApprovals] = useState<ApprovalEntry[]>([]);
  const [chainResult, setChainResult] = useState<AuditVerifyResult | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshKey, setRefreshKey] = useState<number>(0);

  const [filters, setFilters] = useState<AuditFilters>({ q: "", decision: "ALL" });
  const [debouncedQuery, setDebouncedQuery] = useState<string>("");
  const [approvalFilter, setApprovalFilter] = useState<string>("PENDING");

  const syncInFlightRef = useRef(false);
  const requestIdRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQuery(filters.q), 250);
    return () => window.clearTimeout(timer);
  }, [filters.q]);

  useEffect(() => () => abortRef.current?.abort(), []);

  const syncDashboard = useCallback(
    async ({ includeChain = true, force = false }: { includeChain?: boolean; force?: boolean } = {}) => {
      if (!force && syncInFlightRef.current) return;
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const reqId = ++requestIdRef.current;
      syncInFlightRef.current = true;
      const isUnfiltered = !debouncedQuery.trim() && filters.decision === "ALL";
      try {
        const data = await fetchDashboard({
          decision: filters.decision,
          q: debouncedQuery,
          approvalStatus: approvalFilter,
          includeChain,
          signal: controller.signal,
        });
        if (reqId !== requestIdRef.current) return;
        setStatus(data.status);
        setStats(data.stats);
        setLogs(data.logs);
        if (isUnfiltered) {
          setRecentLogs(data.logs);
        } else {
          fetchRecentLogs(8, controller.signal)
            .then((rows) => {
              if (!controller.signal.aborted && reqId === requestIdRef.current) setRecentLogs(rows);
            })
            .catch(() => {
              /* non-blocking */
            });
        }
        setApprovals(data.approvals);
        if (data.chain !== null) setChainResult(data.chain);
        setRefreshKey((k) => k + 1);
      } catch (err) {
        if (controller.signal.aborted || reqId !== requestIdRef.current) return;
        const apiErr = err as ApiError;
        if (apiErr.status === 401) onAuthError(apiErr.message);
        else setStatus({ status: "offline", killed: false, auth_required: false });
      } finally {
        if (reqId === requestIdRef.current) syncInFlightRef.current = false;
      }
    },
    [filters.decision, debouncedQuery, approvalFilter, onAuthError],
  );

  const refreshAll = useCallback(async () => {
    setLoading(true);
    try {
      await syncDashboard({ force: true });
    } finally {
      setLoading(false);
    }
  }, [syncDashboard]);

  const clearLocalDashboard = useCallback(() => {
    setLogs([]);
    setRecentLogs([]);
    setApprovals([]);
    setStats({
      total_logs: 0,
      allowed: 0,
      blocked: 0,
      approved: 0,
      require_approval: 0,
      pending_approvals: 0,
      block_rate: 0,
      avg_latency_ms: 0,
      avg_risk_score: 0,
    });
    setChainResult({ valid: true, broken_id: null, tampered_ids: [], total_logs: 0 });
  }, []);

  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(() => {
      if (!active) return;
      void syncDashboard({ force: true }).finally(() => {
        if (active) setLoading(false);
      });
    }, 0);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [syncDashboard]);

  return {
    status,
    setStatus,
    stats,
    logs,
    recentLogs,
    approvals,
    chainResult,
    setChainResult,
    loading,
    refreshKey,
    filters,
    setFilters,
    approvalFilter,
    setApprovalFilter,
    syncDashboard,
    refreshAll,
    clearLocalDashboard,
  };
}
