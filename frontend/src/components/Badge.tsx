/*
 * Badge.tsx — Shared UI primitives: BansekiLogo, Badge, CountUp, CopyButton, RiskMeter.
 */

import { Check, Copy } from "lucide-react";
import { type MouseEvent, type ReactNode, useEffect, useId, useRef, useState } from "react";
import type { BadgeTone, RiskBreakdown } from "../types";
import { useCopy } from "../hooks/useCopy";
import { parseBreakdown, riskTone } from "../utils";

export function BansekiLogo({ size = 28 }: { size?: number }) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const bgId = `${uid}-bg`;
  const glowId = `${uid}-glow`;
  const gemId = `${uid}-gem`;
  const clipId = `${uid}-clip`;

  return (
    <svg
      className="banseki-logo"
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      role="img"
      aria-label="Banseki"
      style={{
        display: "block",
        flexShrink: 0,
        borderRadius: `${Math.round(size * 0.28)}px`,
        boxShadow: "0 0 0 1px rgba(148, 163, 184, 0.22)",
      }}
    >
      <defs>
        <linearGradient id={bgId} x1="4" y1="2" x2="60" y2="62" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#6D5CE7" />
          <stop offset="48%" stopColor="#C084FC" />
          <stop offset="100%" stopColor="#FDBA74" />
        </linearGradient>
        <radialGradient id={glowId} cx="50%" cy="74%" r="52%">
          <stop offset="0%" stopColor="#FFEDD5" stopOpacity="0.98" />
          <stop offset="55%" stopColor="#F5D0FE" stopOpacity="0.48" />
          <stop offset="100%" stopColor="#6D5CE7" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={gemId} x1="22" y1="14" x2="42" y2="48" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FFFFFF" />
          <stop offset="100%" stopColor="#FFEDD5" />
        </linearGradient>
        <clipPath id={clipId}>
          <rect width="64" height="64" rx="19" />
        </clipPath>
      </defs>
      <g clipPath={`url(#${clipId})`}>
        <rect width="64" height="64" rx="19" fill={`url(#${bgId})`} />
        <circle className="b-logo-dawn" cx="32" cy="46" r="28" fill={`url(#${glowId})`} />
        <path d="M-4 49C14 40 50 40 68 49V68H-4V49Z" fill="#5B21B6" fillOpacity="0.16" />
        <ellipse className="b-logo-halo-back" cx="32" cy="32" rx="23" ry="9.5" stroke="#FFEDD5" strokeWidth="1.6" />
        <g className="b-logo-float">
          <path d="M32 14.5L44.2 30L32 45.5L19.8 30L32 14.5Z" fill={`url(#${gemId})`} fillOpacity="0.97" />
          <path d="M32 14.5L44.2 30L32 31.2V14.5Z" fill="#FFFFFF" fillOpacity="0.6" />
          <path d="M32 31.2L44.2 30L32 45.5V31.2Z" fill="#D8B4FE" fillOpacity="0.42" />
        </g>
        <ellipse
          className="b-logo-halo-front"
          cx="32"
          cy="32"
          rx="23"
          ry="9.5"
          stroke="#FFFFFF"
          strokeWidth="1.9"
          strokeDasharray="40 105"
          strokeLinecap="round"
        />
        <circle className="b-logo-orbit" r="2.4" fill="#FFF7ED" />
        <path
          className="b-logo-glint"
          d="M49 13L50.1 16L53.1 17.1L50.1 18.2L49 21.2L47.9 18.2L44.9 17.1L47.9 16L49 13Z"
          fill="#FFFFFF"
        />
        <path
          className="b-logo-glint-2"
          d="M16 17L16.7 19L18.7 19.7L16.7 20.4L16 22.4L15.3 20.4L13.3 19.7L15.3 19L16 17Z"
          fill="#FFEDD5"
        />
      </g>
    </svg>
  );
}

export function Badge({ tone = "slate", children }: { tone?: BadgeTone; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

export function CountUp({ value = 0, duration = 420 }: { value?: number; duration?: number }) {
  const target = Number(value) || 0;
  const [display, setDisplay] = useState(target);
  const prevRef = useRef(target);

  useEffect(() => {
    const from = prevRef.current;
    prevRef.current = target;
    if (from === target) return undefined;
    let raf = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const p = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      setDisplay(Math.round(from + (target - from) * eased));
      if (p < 1) raf = window.requestAnimationFrame(tick);
    };
    raf = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(raf);
  }, [target, duration]);

  return <>{display}</>;
}

export function CopyButton({ text, label = "Copy" }: { text?: string | null; label?: string }) {
  const { copiedKey, copy } = useCopy(undefined, 1400);
  const copied = copiedKey === "btn";

  function onCopy(e: MouseEvent<HTMLButtonElement>) {
    e.stopPropagation();
    void copy("btn", String(text || ""));
  }

  return (
    <button type="button" className="btn btn-sm" onClick={onCopy} disabled={!text}>
      {copied ? <Check size={12} /> : <Copy size={12} />}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}

export function RiskMeter({
  score = 0,
  breakdown = null,
  compact = false,
  mlModel = null,
}: {
  score?: number;
  breakdown?: RiskBreakdown | string | null;
  compact?: boolean;
  mlModel?: string | null;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(Number(score ?? 0))));
  const tone = riskTone(clamped);
  const bd = parseBreakdown(breakdown);
  const hasBreakdown = Object.keys(bd).length > 0;
  const pct = (val: unknown) => `${Math.round(Math.max(0, Math.min(1, Number(val ?? 0))) * 100)}%`;
  const rawModel = typeof bd.ml_model === "string" ? bd.ml_model : "";
  const folderName = rawModel.startsWith("local:")
    ? rawModel.slice("local:".length).split(/[\\/]/).filter(Boolean).pop() || ""
    : "";
  const mlLabel = rawModel.startsWith("local:")
    ? mlModel || folderName || "bguard"
    : rawModel || mlModel || "ONNX";
  const piiEntities = Array.isArray(bd.pii_entities) ? bd.pii_entities : [];
  const taintObj =
    bd.session_taint && typeof bd.session_taint === "object" && !Array.isArray(bd.session_taint)
      ? bd.session_taint
      : null;
  const taintSources = Array.isArray(taintObj?.sources)
    ? taintObj.sources.map((src) => String(src)).filter(Boolean)
    : [];
  const hasInboundMl = bd.ml_score !== undefined || bd.ml_combined !== undefined;
  const hasOutboundMl = bd.outbound_ml_risk !== undefined && bd.outbound_ml_risk !== null && !hasInboundMl;
  const outboundTier = typeof bd.outbound_ml_tier === "string" ? bd.outbound_ml_tier : "";

  return (
    <div className="risk-meter">
      <div className="risk-meter-head">
        <Badge tone={tone}>Risk {clamped}/100</Badge>
        <div className="risk-bar-track" aria-label={`Risk score ${clamped} out of 100`}>
          <div className={`risk-bar-fill fill-${tone}`} style={{ width: `${clamped}%` }} />
        </div>
      </div>

      {!compact && hasBreakdown && (
        <div className="risk-pills">
          {hasOutboundMl ? (
            <span className="risk-pill">
              Outbound ML: {pct(bd.outbound_ml_risk)}
              {outboundTier ? ` (${outboundTier})` : ""}
            </span>
          ) : hasInboundMl ? (
            <span className="risk-pill">
              {mlLabel}: {pct(bd.ml_score ?? bd.ml_combined)}
            </span>
          ) : null}
          <span className="risk-pill">
            PII: {pct(bd.pii_risk)}
            {piiEntities.length > 0 ? ` (${piiEntities.join(", ")})` : ""}
          </span>
          {taintSources.length > 0 && (
            <span className="risk-pill">
              Rule-of-Two: {taintSources.join(", ")}
            </span>
          )}
        </div>
      )}

      {compact && taintSources.length > 0 && (
        <div className="risk-pills">
          <span className="risk-pill">
            Rule-of-Two: {taintSources.join(", ")}
          </span>
        </div>
      )}
    </div>
  );
}
