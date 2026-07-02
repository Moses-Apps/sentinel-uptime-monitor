/**
 * Shared authentication state for the fullstack-oidc reference app.
 *
 * Identity + posture are SERVER STATE, so they live in TanStack Query
 * (`useMe` / `usePublicInfo` in ../api/hooks) — not in hand-rolled
 * useState + useEffect-fetch. This provider layers the OIDC BFF bootstrap
 * lifecycle on top of those queries:
 *   1. The `me` query reads the existing session cookie (`GET /api/v1/me`).
 *   2. If it resolves anonymous, a silent (`prompt=none`) SSO probe runs
 *      ONCE in a hidden iframe — invisible if the user is already logged
 *      into Moses — then the `me` query is invalidated to re-read.
 *   3. Otherwise the user is anonymous and clicks "Sign in".
 *
 * Every page reads the derived phase via `useAuth()` so the demo pages all
 * reflect the same identity without each re-fetching.
 */
import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useMe, usePublicInfo } from '../api/hooks';
import { setUnauthenticatedHandler } from '../api/queryClient';
import { queryKeys } from '../api/queryKeys';
import type { MeResponse, PublicInfo } from '../api/client';
import { attemptSilentSSO, startInteractiveLogin, logout } from './silentSSO';

/** Where the bootstrap currently stands. */
export type AuthPhase = 'loading' | 'authenticated' | 'anonymous';

/** How the current session was established (for the demo narration). */
export type AuthVia = 'session' | 'silent-sso' | 'none';

export interface AuthState {
  phase: AuthPhase;
  /** The authenticated principal, or null when anonymous. */
  me: MeResponse | null;
  /** Always-public backend metadata (best-effort). */
  info: PublicInfo | null;
  /** How the session was obtained — drives the "silent SSO" narration. */
  via: AuthVia;
  /** Human-readable note about the last bootstrap outcome. */
  note: string;
  /** Re-read the identity (used after sign-in returns / a silent probe). */
  refresh: () => Promise<void>;
  /** Navigate to the interactive Keycloak login. */
  signIn: () => void;
  /** RP-initiated logout. */
  signOut: () => void;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const meQuery = useMe();
  const infoQuery = usePublicInfo();

  // `via` records HOW the (server-owned) identity was obtained, for the
  // demo narration; `probe` tracks the silent-SSO attempt's lifecycle so
  // the derived phase can hold `loading` until it settles.
  const [via, setVia] = useState<AuthVia>('none');
  const [probe, setProbe] = useState<'idle' | 'pending' | 'done'>('idle');
  // Guard so the silent-SSO probe runs at most once per anonymous result.
  const silentTried = useRef(false);

  const me = meQuery.data ?? null;
  const info = infoQuery.data ?? null;

  // A 401 on ANY protected query (e.g. the status poll after the access-token
  // boundary) re-arms the silent probe and re-reads `me`. Re-reading `me` makes
  // it resolve anonymous, which drives the bootstrap effect below to run silent
  // SSO exactly once — a single clean re-auth instead of a 401 busy-loop.
  useEffect(() => {
    setUnauthenticatedHandler(() => {
      silentTried.current = false;
      setProbe('idle');
      void qc.invalidateQueries({ queryKey: queryKeys.me });
    });
    return () => setUnauthenticatedHandler(null);
  }, [qc]);

  // Bootstrap orchestration (an imperative side-effect, NOT data-into-useState:
  // the data lives in Query). When the `me` query settles to anonymous and a
  // silent probe has not yet been tried, run it once; if it establishes a
  // session, invalidate `me` so Query re-reads the now-authenticated identity.
  useEffect(() => {
    if (meQuery.isPending) return;
    if (me?.authenticated) {
      setVia((prev) => (prev === 'none' ? 'session' : prev));
      return;
    }
    if (silentTried.current) return;
    silentTried.current = true;
    setProbe('pending');
    void (async () => {
      try {
        const silent = await attemptSilentSSO();
        if (silent.authenticated) {
          setVia('silent-sso');
          await qc.invalidateQueries({ queryKey: queryKeys.me });
        }
      } finally {
        setProbe('done');
      }
    })();
  }, [meQuery.isPending, me?.authenticated, qc]);

  // The anonymous phase is only surfaced once the silent probe has
  // SETTLED — flashing the "Sign in" state while the probe silently
  // re-authenticates made every refresh look like a logout.
  const phase: AuthPhase = meQuery.isPending
    ? 'loading'
    : me?.authenticated
      ? 'authenticated'
      : probe === 'done'
        ? 'anonymous'
        : 'loading';

  const note = me?.authenticated
    ? via === 'silent-sso'
      ? 'Signed in silently via prompt=none — no login page was shown.'
      : 'Signed in from an existing session cookie.'
    : silentTried.current
      ? 'Silent SSO did not establish a session. Click "Sign in".'
      : 'Not signed in.';

  const value = useMemo<AuthState>(
    () => ({
      phase,
      me,
      info,
      via,
      note,
      refresh: async () => {
        silentTried.current = false;
        setProbe('idle');
        await qc.invalidateQueries({ queryKey: queryKeys.me });
      },
      signIn: () => startInteractiveLogin(),
      signOut: () => logout(),
    }),
    [phase, me, info, via, note, qc],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

/** Read the shared auth state. Must be used under an `AuthProvider`. */
export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an <AuthProvider>');
  }
  return ctx;
}
