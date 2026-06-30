// Typed transport layer for Sentinel.
//   - Reads: fetchAPI (GET, JSON in).
//   - Writes: mutateAPI (body in, JSON entity back) / mutateVoid (no body back).
// RELATIVE paths only ('api/v1/...', never '/api/...') so the nginx subpath
// proxy works under /apps/<tenant>/<slug>/.
//
// credentials:'same-origin' carries the HttpOnly session cookie set by the
// vendored oidcauth BFF middleware. The browser never holds a token.
//
// AbortSignal is threaded so TanStack Query can cancel in-flight requests on
// unmount / key change / refetch supersession.

/** The authenticated principal, as returned by GET /api/v1/me. */
export interface MeResponse {
  authenticated: boolean;
  source: 'session' | 'moses-headers' | '';
  subject: string;
  email: string;
  name: string;
  username: string;
  roles: string[];
  is_app_admin: boolean;
}

/** Always-public app metadata from GET /api/v1/public-info. */
export interface PublicInfo {
  app: string;
  oidc_enabled: boolean;
  known_roles: string[];
}

/** A notification profile (altitude 2). */
export interface Profile {
  id: string;
  name: string;
  description: string;
  color: string;
  is_selected: boolean;
  created_at: string;
  updated_at: string;
}

/** Fields a client may set when creating/updating a profile. */
export interface ProfileInput {
  name: string;
  description?: string;
  color?: string;
}

/** The aggregated traffic light from GET /api/v1/status (altitude 1). */
export type Light = 'green' | 'yellow' | 'red';
export interface Status {
  light: Light;
  selected_profiles: number;
  total_endpoints: number;
  open_outages: number;
  evaluated_at: string;
}

/**
 * Thrown by the client when the session is missing/expired (401). Hooks catch
 * this to drop the query result and let the auth layer re-establish a session,
 * rather than surfacing a raw error banner.
 */
export class UnauthenticatedError extends Error {
  constructor() {
    super('unauthenticated');
    this.name = 'UnauthenticatedError';
  }
}

// Normalize an unknown thrown value to a message.
export function getErrorMessage(e: unknown): string {
  if (e instanceof Error) return e.message;
  if (typeof e === 'string') return e;
  return 'Unexpected error';
}

// Build a rich error from a non-2xx response, surfacing the server's body.
async function failure(response: Response): Promise<never> {
  let detail = '';
  try {
    detail = (await response.text()).trim();
  } catch {
    /* body already consumed / unavailable */
  }
  const base = `API error ${response.status}`;
  throw new Error(detail ? `${base}: ${detail.slice(0, 300)}` : `${base}: ${response.statusText || 'request failed'}`);
}

async function fetchAPI<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
    signal,
  });
  if (response.status === 401) throw new UnauthenticatedError();
  if (!response.ok) return failure(response);
  return response.json() as Promise<T>;
}

async function mutateAPI<T>(path: string, method: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  if (response.status === 401) throw new UnauthenticatedError();
  if (!response.ok) return failure(response);
  return response.json() as Promise<T>;
}

async function mutateVoid(path: string, method: string): Promise<void> {
  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
  });
  if (response.status === 401) throw new UnauthenticatedError();
  if (!response.ok && response.status !== 204) return failure(response) as Promise<never>;
}

// ---- Auth ------------------------------------------------------------------

/**
 * Fetch the current identity. Resolves `null` when the caller is not
 * authenticated (the backend returns 401) — the auth bootstrap then runs
 * silent SSO or the interactive login.
 */
export async function getMe(signal?: AbortSignal): Promise<MeResponse | null> {
  const resp = await fetch('api/v1/me', {
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
    signal,
  });
  if (resp.status === 401) return null;
  if (!resp.ok) return failure(resp);
  return resp.json() as Promise<MeResponse>;
}

/** Fetch public app metadata (never requires a session). */
export const getPublicInfo = (signal?: AbortSignal) => fetchAPI<PublicInfo>('api/v1/public-info', signal);

// ---- Overview status -------------------------------------------------------

export const getStatus = (signal?: AbortSignal) => fetchAPI<Status>('api/v1/status', signal);

// ---- Profiles CRUD ---------------------------------------------------------

export const listProfiles = (signal?: AbortSignal) => fetchAPI<Profile[]>('api/v1/profiles', signal);

export const getProfile = (id: string, signal?: AbortSignal) =>
  fetchAPI<Profile>(`api/v1/profiles/${encodeURIComponent(id)}`, signal);

export const createProfile = (input: ProfileInput) =>
  mutateAPI<Profile>('api/v1/profiles', 'POST', input);

export const updateProfile = (id: string, input: ProfileInput) =>
  mutateAPI<Profile>(`api/v1/profiles/${encodeURIComponent(id)}`, 'PUT', input);

export const deleteProfile = (id: string) =>
  mutateVoid(`api/v1/profiles/${encodeURIComponent(id)}`, 'DELETE');

export const selectProfile = (id: string) =>
  mutateAPI<Profile>(`api/v1/profiles/${encodeURIComponent(id)}/select`, 'POST');
