// Typed transport layer for Sentinel.
//   - Reads: fetchAPI (GET, JSON in).
//   - Writes: mutateAPI (body in, JSON entity back) / mutateVoid (no body back).
// Every path is passed bare ('api/v1/...') and run through getAPIURL, which
// prepends the live base path ONCE to produce an absolute, route-independent
// URL. Bare path-relative fetches would resolve against the current SPA
// sub-route and 404 into the index.html SPA fallback (SENT-2) — see
// utils/baseUrl.ts.
//
// credentials:'same-origin' carries the HttpOnly session cookie set by the
// vendored oidcauth BFF middleware. The browser never holds a token.
//
// AbortSignal is threaded so TanStack Query can cancel in-flight requests on
// unmount / key change / refetch supersession.

import { getAPIURL } from '../utils/baseUrl';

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
  /** Whether this person may create/change monitors, credentials and designs. */
  can_write?: boolean;
  /** The app role a tenant admin must grant for that. */
  write_role?: string;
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

/** Per-endpoint roll-up inside a profile's status (drill-down). */
export interface EndpointStatus {
  endpoint_id: string;
  name: string;
  status: Light;
  /** ISO start of the current open outage, or null when up. */
  outage_started_at: string | null;
}

/** Per-profile roll-up: the worst of its endpoints, plus that breakdown. */
export interface ProfileStatus {
  profile_id: string;
  name: string;
  severity: Light;
  endpoints: EndpointStatus[];
}

export interface Status {
  light: Light;
  selected_profiles: number;
  total_endpoints: number;
  open_outages: number;
  evaluated_at: string;
  /** Per-profile / per-endpoint breakdown powering the drill-down. */
  profiles: ProfileStatus[];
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

// A Go nil slice encodes as JSON `null`, not `[]`. Pass every list from an API
// response through asList at the transport boundary so components can always
// `.map` it — a crash on null renders a blank page.
export function asList<T>(list: T[] | null | undefined): T[] {
  return Array.isArray(list) ? list : [];
}

// The backend answers refusals with stable machine codes. Say what happened and
// what to do, instead of printing `API error 400: {"error":"..."}`.
const API_CODE_MESSAGES: Record<string, string> = {
  url_target_not_allowed:
    'This address is not allowed. Sentinel only monitors public internet addresses (no localhost, private networks, cluster-internal names or cloud metadata).',
  issuer_target_not_allowed:
    'The sign-in server address is not allowed. Sentinel only contacts public internet addresses.',
  target_not_allowed:
    'The notification target is not allowed. Webhooks and mail providers must be public https/http addresses.',
  issuer_must_be_https: 'The sign-in server must use https because the password is sent to it.',
  url_must_be_http: 'Enter a full http(s):// address without a user name or password in it.',
  agent_forbidden: 'This change can only be made by a signed-in person in the app, not by an agent.',
  role_required: 'Your account lacks the app role required to change monitors. Ask a tenant admin to grant it.',
  endpoint_limit_reached: 'The monitor limit for this app is reached. Remove a monitor or ask an operator to raise the limit.',
  check_too_soon: 'That monitor was just checked. Wait about ten seconds and try again.',
  invalid_headers: 'A request header is not allowed (too many, too long, a reserved name, or invalid characters).',
  invalid_target: 'The notification target is invalid.',
  invalid_interval: 'The check interval must be at least 30 seconds.',
};

export function friendlyApiError(message: string): string {
  const m = /"error"\s*:\s*"([a-z_]+)"/.exec(message);
  return (m && API_CODE_MESSAGES[m[1]]) || message;
}

// Normalize an unknown thrown value to a message.
export function getErrorMessage(e: unknown): string {
  if (e instanceof Error) return friendlyApiError(e.message);
  if (typeof e === 'string') return friendlyApiError(e);
  return 'Unexpected error';
}

/**
 * True when an error is the backend's "documented stub" 501 (a route a
 * downstream lane will fill in). The profile workspace uses this to show a
 * calm "delivered by the … lane" note instead of a red error banner, so the
 * UI degrades gracefully while building against the contract.
 */
export function isNotImplemented(e: unknown): boolean {
  const m = getErrorMessage(e);
  return m.includes('API error 501') || m.includes('not_implemented');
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

/**
 * Parse a 2xx response body as JSON, but ONLY after confirming the server
 * actually sent JSON. If an /api request ever 200s with HTML (e.g. a
 * misconfigured proxy serving the SPA index.html), this surfaces a clear,
 * actionable error instead of the cryptic `Unexpected token '<' ... is not
 * valid JSON` crash that response.json() would throw (SENT-2).
 */
async function parseJSON<T>(response: Response): Promise<T> {
  const contentType = response.headers.get('content-type') ?? '';
  if (!contentType.toLowerCase().includes('application/json')) {
    let snippet = '';
    try {
      snippet = (await response.text()).trim().slice(0, 120);
    } catch {
      /* body unavailable */
    }
    throw new Error(
      `Expected JSON but received "${contentType || 'unknown content-type'}" ` +
        `(status ${response.status}). The API request did not reach the backend.` +
        (snippet ? ` Body began: ${snippet}` : ''),
    );
  }
  return response.json() as Promise<T>;
}

async function fetchAPI<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(getAPIURL(path), {
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
    signal,
  });
  if (response.status === 401) throw new UnauthenticatedError();
  if (!response.ok) return failure(response);
  return parseJSON<T>(response);
}

async function mutateAPI<T>(path: string, method: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const response = await fetch(getAPIURL(path), {
    method,
    credentials: 'same-origin',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  if (response.status === 401) throw new UnauthenticatedError();
  if (!response.ok) return failure(response);
  return parseJSON<T>(response);
}

async function mutateVoid(path: string, method: string): Promise<void> {
  const response = await fetch(getAPIURL(path), {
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
  const resp = await fetch(getAPIURL('api/v1/me'), {
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
    signal,
  });
  if (resp.status === 401) return null;
  if (!resp.ok) return failure(resp);
  const me = await parseJSON<MeResponse>(resp);
  // Defence in depth: never hand the app a null/missing list (blank-page crash).
  return { ...me, roles: asList(me.roles) };
}

/** Fetch public app metadata (never requires a session). */
export const getPublicInfo = (signal?: AbortSignal) => fetchAPI<PublicInfo>('api/v1/public-info', signal);

// ---- Overview status -------------------------------------------------------

export const getStatus = async (signal?: AbortSignal): Promise<Status> => {
  const st = await fetchAPI<Status>('api/v1/status', signal);
  return { ...st, profiles: asList(st.profiles).map((p) => ({ ...p, endpoints: asList(p.endpoints) })) };
};

// ---- Profiles CRUD ---------------------------------------------------------

export const listProfiles = async (signal?: AbortSignal) => asList(await fetchAPI<Profile[] | null>('api/v1/profiles', signal));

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

// ===========================================================================
// Altitude 3 — endpoints, checks, notification designs, platform actions.
// These consume the documented B1/B2/C1/C2 route contract. While those lanes
// are still stubs the collection GETs return `[]` and writes return 501; the
// UI handles both (see isNotImplemented) and builds against the real shapes.
// Item routes follow the same `/api/v1/<collection>/{id}` shape as endpoints.
// RELATIVE paths only — never a leading slash.
// ===========================================================================

const eid = encodeURIComponent;

// ---- Endpoints (B1 public, B2 private) -------------------------------------

export type EndpointKind = 'public' | 'private';

/** Non-secret metadata about a private endpoint's stored credential. */
export interface CredentialMeta {
  auth_type: string;
  keycloak_issuer: string;
  keycloak_client_id: string;
  username: string;
  /** Whether a secret is stored. The secret itself is NEVER returned. */
  has_secret: boolean;
  updated_at?: string;
}

export interface Endpoint {
  id: string;
  profile_id: string;
  name: string;
  kind: EndpointKind;
  url: string;
  method: string;
  expected_status_codes: number[];
  expected_body_regex: string | null;
  interval_seconds: number;
  timeout_seconds: number;
  request_headers: Record<string, string>;
  is_enabled: boolean;
  created_at: string;
  updated_at: string;
  /** Set on an update that cleared stored headers/credentials (address moved to another host). */
  notice?: string;
  /** Present for private endpoints (metadata only, never the secret). */
  credential?: CredentialMeta | null;
}

/** Write-only credential block for private endpoints. */
export interface CredentialInput {
  keycloak_issuer: string;
  keycloak_client_id: string;
  username: string;
  /** Plaintext password — sent on set/rotate only; omit to keep the stored one. */
  password?: string;
}

export interface EndpointInput {
  name: string;
  kind: EndpointKind;
  url: string;
  method: string;
  expected_status_codes: number[];
  expected_body_regex?: string | null;
  interval_seconds: number;
  timeout_seconds: number;
  request_headers: Record<string, string>;
  is_enabled: boolean;
  /** For private endpoints — the (write-only) credential to set on create. */
  credential?: CredentialInput;
}

/** A single probe result (append-only series). */
export interface Check {
  id: string;
  endpoint_id: string;
  checked_at: string;
  status: 'up' | 'down';
  status_code: number | null;
  latency_ms: number | null;
  error: string | null;
}

export const listEndpoints = async (profileId: string, signal?: AbortSignal) =>
  asList(await fetchAPI<Endpoint[] | null>(`api/v1/profiles/${eid(profileId)}/endpoints`, signal));

export const createEndpoint = (profileId: string, input: EndpointInput) =>
  mutateAPI<Endpoint>(`api/v1/profiles/${eid(profileId)}/endpoints`, 'POST', input);

export const updateEndpoint = (id: string, input: EndpointInput) =>
  mutateAPI<Endpoint>(`api/v1/endpoints/${eid(id)}`, 'PUT', input);

export const deleteEndpoint = (id: string) =>
  mutateVoid(`api/v1/endpoints/${eid(id)}`, 'DELETE');

/** Set or rotate a private endpoint's write-only credential (B2 contract). */
export const setEndpointCredential = (id: string, input: CredentialInput) =>
  mutateAPI<Endpoint>(`api/v1/endpoints/${eid(id)}/credentials`, 'PUT', input);

/** Trigger an immediate probe ("check now"). Best-effort; may be a stub. */
export const checkEndpointNow = (id: string) =>
  mutateAPI<Check>(`api/v1/endpoints/${eid(id)}/check`, 'POST');

export const listChecks = async (endpointId: string, signal?: AbortSignal) =>
  asList(await fetchAPI<Check[] | null>(`api/v1/endpoints/${eid(endpointId)}/checks`, signal));

// ---- Notification designs (C1) ---------------------------------------------

export type NotificationChannel = 'email' | 'webhook' | 'in_app';
export type NotificationTrigger = 'down' | 'up' | 'both';

export interface NotificationDesign {
  id: string;
  profile_id: string;
  name: string;
  channel: NotificationChannel;
  subject_template: string;
  body_template: string;
  trigger_on: NotificationTrigger;
  target: Record<string, unknown>;
  is_enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface NotificationInput {
  name: string;
  channel: NotificationChannel;
  subject_template: string;
  body_template: string;
  trigger_on: NotificationTrigger;
  target: Record<string, unknown>;
  is_enabled: boolean;
}

/** What the C1 render-preview endpoint returns. */
export interface RenderedPreview {
  subject: string;
  body: string;
}

export const listNotifications = async (profileId: string, signal?: AbortSignal) =>
  asList(await fetchAPI<NotificationDesign[] | null>(`api/v1/profiles/${eid(profileId)}/notifications`, signal));

export const createNotification = (profileId: string, input: NotificationInput) =>
  mutateAPI<NotificationDesign>(`api/v1/profiles/${eid(profileId)}/notifications`, 'POST', input);

export const updateNotification = (id: string, input: NotificationInput) =>
  mutateAPI<NotificationDesign>(`api/v1/notifications/${eid(id)}`, 'PUT', input);

export const deleteNotification = (id: string) =>
  mutateVoid(`api/v1/notifications/${eid(id)}`, 'DELETE');

/** Server-side live preview (C1). Falls back to a local render on failure. */
export const previewNotification = (
  profileId: string,
  draft: Pick<NotificationInput, 'channel' | 'subject_template' | 'body_template'> & {
    vars?: Record<string, string>;
  },
  signal?: AbortSignal,
) => mutateAPI<RenderedPreview>(`api/v1/profiles/${eid(profileId)}/notifications/preview`, 'POST', draft, signal);

/** Fire a one-off test delivery for a saved design. Best-effort. */
export const testNotification = (id: string) =>
  mutateAPI<{ delivered: boolean; detail?: string }>(`api/v1/notifications/${eid(id)}/test`, 'POST');

// ---- Platform actions (C2, admin-gated) ------------------------------------

export type ActionTrigger = 'down' | 'up';

export interface PlatformAction {
  id: string;
  profile_id: string;
  name: string;
  action_type: string;
  prompt_template: string;
  trigger_on: ActionTrigger;
  is_admin_approved: boolean;
  approved_by: string | null;
  approved_at: string | null;
  is_enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface ActionInput {
  name: string;
  action_type: string;
  prompt_template: string;
  trigger_on: ActionTrigger;
  is_enabled: boolean;
}

export const listActions = async (profileId: string, signal?: AbortSignal) =>
  asList(await fetchAPI<PlatformAction[] | null>(`api/v1/profiles/${eid(profileId)}/actions`, signal));

export const createAction = (profileId: string, input: ActionInput) =>
  mutateAPI<PlatformAction>(`api/v1/profiles/${eid(profileId)}/actions`, 'POST', input);

export const updateAction = (id: string, input: ActionInput) =>
  mutateAPI<PlatformAction>(`api/v1/actions/${eid(id)}`, 'PUT', input);

export const deleteAction = (id: string) =>
  mutateVoid(`api/v1/actions/${eid(id)}`, 'DELETE');

/** Admin-only approval toggle (server enforces; UI hides for non-admins). */
export const approveAction = (id: string) =>
  mutateAPI<PlatformAction>(`api/v1/actions/${eid(id)}/approve`, 'POST');

export const unapproveAction = (id: string) =>
  mutateAPI<PlatformAction>(`api/v1/actions/${eid(id)}/unapprove`, 'POST');
