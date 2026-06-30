// A ticking clock hook. Returns Date.now() and re-renders every `intervalMs`
// so live, derived labels (outage durations, "updated Ns ago") stay current
// between the data refetches that TanStack Query drives. The interval is torn
// down on unmount and paused (no timer) when `enabled` is false.
import { useEffect, useState } from 'react';

export function useNow(intervalMs = 1000, enabled = true): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!enabled) return;
    setNow(Date.now());
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs, enabled]);
  return now;
}
