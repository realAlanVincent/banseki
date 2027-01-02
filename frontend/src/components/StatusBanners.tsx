/*
 * StatusBanners.tsx — Global status banners shown only when something needs attention
 * (Kill Switch engaged, gateway offline, or API key required).
 */

import type { StatusData } from "../types";

interface StatusBannersProps {
  status: StatusData | null;
  authBanner: string;
  killBusy: boolean;
  onResumeGateway: () => void;
  onRefresh: () => void;
  onDismissAuth: () => void;
}

export default function StatusBanners({
  status,
  authBanner,
  killBusy,
  onResumeGateway,
  onRefresh,
  onDismissAuth,
}: StatusBannersProps) {
  return (
    <>
      {status?.killed && (
        <div className="banner banner-crimson" role="alert">
          <span>
            <strong>Kill Switch active</strong> — All AI tool calls are blocked until resumed.
          </span>
          <button type="button" className="btn btn-sm btn-emerald" onClick={onResumeGateway} disabled={killBusy}>
            Resume
          </button>
        </div>
      )}

      {status?.status === "offline" && (
        <div className="banner banner-crimson" role="alert">
          <span>Gateway unreachable — reconnecting…</span>
          <button type="button" className="btn btn-sm" onClick={onRefresh}>
            Retry
          </button>
        </div>
      )}

      {authBanner && (
        <div className="banner banner-amber" role="alert">
          <span>{authBanner} — set your X-API-Key inside the Status menu.</span>
          <button type="button" className="btn btn-sm" onClick={onDismissAuth}>
            Dismiss
          </button>
        </div>
      )}
    </>
  );
}
