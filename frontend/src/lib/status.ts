// Per-endpoint live status derivation from the /checks series.
//
// Lane B's /api/status/overview is the source of truth for the aggregate
// traffic light (D2). For the per-endpoint pill + sparkline on the profile
// page we derive a lightweight view from the endpoint's recent check series,
// which is always available (the stub returns []), so this degrades to an
// honest "Unknown" rather than erroring when the engine hasn't run yet.

import type { Check, Endpoint } from '../api/client';

/** What a status pill can show. Never color-only — paired with icon + label. */
export type EndpointState = 'up' | 'down' | 'unknown' | 'disabled';

export interface EndpointHealth {
  state: EndpointState;
  /** Most recent check, if any. */
  last: Check | null;
  /** Latencies oldest→newest, for the sparkline (nulls dropped). */
  latencies: number[];
  /** Newest→oldest sample size considered. */
  sampleCount: number;
}

/** Sort checks oldest→newest by checked_at (stable, non-mutating). */
function chronological(checks: Check[]): Check[] {
  return [...checks].sort((a, b) => Date.parse(a.checked_at) - Date.parse(b.checked_at));
}

/**
 * Derive an endpoint's health from its check series. A disabled endpoint is
 * reported `disabled` regardless of history (it isn't being probed). With no
 * checks the state is `unknown` (engine hasn't reported yet).
 */
export function deriveHealth(endpoint: Endpoint, checks: Check[]): EndpointHealth {
  const ordered = chronological(checks);
  const last = ordered.length ? ordered[ordered.length - 1] : null;
  const latencies = ordered
    .map((c) => c.latency_ms)
    .filter((n): n is number => typeof n === 'number' && Number.isFinite(n));

  let state: EndpointState;
  if (!endpoint.is_enabled) state = 'disabled';
  else if (!last) state = 'unknown';
  else state = last.status === 'up' ? 'up' : 'down';

  return { state, last, latencies, sampleCount: ordered.length };
}

/** Human label for a state — used so status never depends on color alone. */
export function stateLabel(state: EndpointState): string {
  switch (state) {
    case 'up':
      return 'Up';
    case 'down':
      return 'Down';
    case 'disabled':
      return 'Disabled';
    default:
      return 'Unknown';
  }
}

/** Compact relative-time label, e.g. "just now", "3m ago", "2h ago". */
export function timeAgo(iso: string, now: number = Date.now()): string {
  const then = Date.parse(iso);
  if (!Number.isFinite(then)) return '';
  const secs = Math.max(0, Math.round((now - then) / 1000));
  if (secs < 10) return 'just now';
  if (secs < 60) return `${secs}s ago`;
  const mins = Math.round(secs / 60);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

/**
 * Live outage duration from an ISO start to `now`, as a compact, monotonically
 * ticking label: "12s", "4m 12s", "1h 03m". Used for the drill-down so a
 * viewer can watch an outage age toward the 5-minute red threshold. Returns
 * "—" for a missing/unparseable start.
 */
export function formatDuration(iso: string | null, now: number = Date.now()): string {
  if (!iso) return '—';
  const then = Date.parse(iso);
  if (!Number.isFinite(then)) return '—';
  const total = Math.max(0, Math.floor((now - then) / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h}h ${String(m).padStart(2, '0')}m`;
  if (m > 0) return `${m}m ${String(s).padStart(2, '0')}s`;
  return `${s}s`;
}
