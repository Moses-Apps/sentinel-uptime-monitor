import { QueryCache, QueryClient } from '@tanstack/react-query';
import { UnauthenticatedError } from './client';

// A single re-auth handler, registered by the AuthProvider. When ANY query
// throws UnauthenticatedError (a session that lapsed mid-flight — e.g. the
// status poll after the access-token boundary), the cache notifies this handler
// ONCE so the auth layer can run a single silent SSO re-auth instead of letting
// the poller hammer the 401ing endpoint every tick.
let onUnauthenticated: (() => void) | null = null;

/** Register (or clear, with null) the global 401 re-auth handler. */
export function setUnauthenticatedHandler(fn: (() => void) | null): void {
  onUnauthenticated = fn;
}

// Canonical Moses query client (shared singleton).
//
// Defaults tuned for a deployed Moses app:
//   - staleTime 30s: data stays fresh across remounts/route changes, so
//     navigating back to a page doesn't trigger a refetch storm.
//   - retry: one retry on transient failures, but NEVER retry a 401 —
//     an expired/missing session is resolved by the auth layer (silent
//     SSO / interactive login), not by hammering the protected route.
//   - refetchOnWindowFocus off: Moses apps render inside iframes (embed
//     mode, Tauri); focus churn there is noisy and not a useful trigger.
//
// Real-time updates are driven by explicit cache invalidation (see hooks.ts
// mutations), NOT by focus/interval polling.
export const queryClient = new QueryClient({
  // A lapsed-session 401 on any query triggers a SINGLE silent re-auth via the
  // registered handler; the auth layer dedupes (it re-reads `me`, then runs one
  // silent SSO probe). Polling queries additionally stop their interval on a
  // 401 (see useStatus) so nothing busy-loops while re-auth is in flight.
  queryCache: new QueryCache({
    onError: (error) => {
      if (error instanceof UnauthenticatedError) onUnauthenticated?.();
    },
  }),
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      retry: (failureCount, error) => {
        if (error instanceof UnauthenticatedError) return false;
        return failureCount < 1;
      },
      refetchOnWindowFocus: false,
    },
  },
});
