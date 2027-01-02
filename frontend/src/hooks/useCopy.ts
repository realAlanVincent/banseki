/*
 * useCopy.ts — Shared clipboard copy helper with timed indicator and optional toast callback.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import type { NotifyFn } from "@/types";

export function useCopy(onNotify?: NotifyFn, resetMs = 1500) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const copy = useCallback(
    async (key: string, value: string, label?: string) => {
      try {
        await navigator.clipboard.writeText(value);
        setCopiedKey(key);
        if (label) onNotify?.(`Copied ${label}`, "emerald");
        if (timerRef.current !== null) window.clearTimeout(timerRef.current);
        timerRef.current = window.setTimeout(() => {
          setCopiedKey(null);
          timerRef.current = null;
        }, resetMs);
      } catch {
        onNotify?.("Clipboard unavailable", "amber");
      }
    },
    [onNotify, resetMs],
  );

  return { copiedKey, copy };
}
