// Canonical Moses data-layer hooks for Sentinel.
//
// Components consume these — NEVER call fetch()/the client directly from a
// component, and NEVER load data in a useEffect. Reads are useQuery; writes are
// useMutation with explicit cache invalidation. The queryFn signal is threaded
// so Query can cancel in-flight requests on unmount / key change / refetch.
//
// AUTH + QUERY INTERPLAY:
//   - useMe()       drives the auth lifecycle; null === anonymous.
//   - useProfiles() / useStatus() are gated by `enabled` on the authenticated
//     phase, so the protected routes are never hit while anonymous.
//   - a 401 thrown mid-session surfaces as UnauthenticatedError (the query
//     client never retries it) — the caller falls back to the sign-in action.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { queryKeys } from './queryKeys';
import {
  getMe,
  getPublicInfo,
  getStatus,
  listProfiles,
  getProfile,
  createProfile,
  updateProfile,
  deleteProfile,
  selectProfile,
  listEndpoints,
  createEndpoint,
  updateEndpoint,
  deleteEndpoint,
  setEndpointCredential,
  checkEndpointNow,
  listChecks,
  listNotifications,
  createNotification,
  updateNotification,
  deleteNotification,
  previewNotification,
  testNotification,
  listActions,
  createAction,
  updateAction,
  deleteAction,
  approveAction,
  unapproveAction,
  UnauthenticatedError,
  type ProfileInput,
  type EndpointInput,
  type NotificationInput,
  type ActionInput,
} from './client';

// ---- Reads -----------------------------------------------------------------

/** The authenticated principal (null when anonymous). Source of auth truth. */
export function useMe() {
  return useQuery({ queryKey: queryKeys.me, queryFn: ({ signal }) => getMe(signal) });
}

/** Always-public backend posture — no session required. */
export function usePublicInfo() {
  return useQuery({ queryKey: queryKeys.publicInfo, queryFn: ({ signal }) => getPublicInfo(signal) });
}

/**
 * Overview traffic light. Gated by auth state and polled while mounted.
 *
 * The poll interval BACKS OFF on a 401: if the last fetch threw
 * UnauthenticatedError (the session lapsed mid-session), polling stops instead
 * of hammering the endpoint every 15s. The query client's cache handler runs a
 * single silent re-auth; once `me` is re-established `enabled` flips back on and
 * polling resumes. This is the fix for the 401 console flood.
 */
export function useStatus(enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.status,
    queryFn: ({ signal }) => getStatus(signal),
    enabled,
    refetchInterval: (query) => {
      if (!enabled) return false;
      if (query.state.error instanceof UnauthenticatedError) return false;
      return 15_000;
    },
  });
}

/** The caller's notification profiles. Gated by auth state. */
export function useProfiles(enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.profiles,
    queryFn: ({ signal }) => listProfiles(signal),
    enabled,
  });
}

/** A single profile. Gated by auth state + a present id. */
export function useProfile(id: string | undefined, enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.profile(id ?? ''),
    queryFn: ({ signal }) => getProfile(id as string, signal),
    enabled: enabled && !!id,
  });
}

// ---- Writes (mutation + invalidation) --------------------------------------
// Invalidate profiles AND status on every write — a profile change can move
// the Overview light (e.g. selecting a profile with an open outage).

function useProfilesInvalidation() {
  const qc = useQueryClient();
  return () => {
    void qc.invalidateQueries({ queryKey: queryKeys.profiles });
    void qc.invalidateQueries({ queryKey: queryKeys.status });
  };
}

export function useCreateProfile() {
  const invalidate = useProfilesInvalidation();
  return useMutation({
    mutationFn: (input: ProfileInput) => createProfile(input),
    onSuccess: invalidate,
  });
}

export function useUpdateProfile() {
  const qc = useQueryClient();
  const invalidate = useProfilesInvalidation();
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: ProfileInput }) => updateProfile(id, input),
    onSuccess: (p) => {
      invalidate();
      void qc.invalidateQueries({ queryKey: queryKeys.profile(p.id) });
    },
  });
}

export function useDeleteProfile() {
  const invalidate = useProfilesInvalidation();
  return useMutation({
    mutationFn: (id: string) => deleteProfile(id),
    onSuccess: invalidate,
  });
}

export function useSelectProfile() {
  const qc = useQueryClient();
  const invalidate = useProfilesInvalidation();
  return useMutation({
    mutationFn: (id: string) => selectProfile(id),
    onSuccess: (p) => {
      invalidate();
      void qc.invalidateQueries({ queryKey: queryKeys.profile(p.id) });
    },
  });
}

// ===========================================================================
// Altitude 3 — endpoints, checks, notifications, actions.
// Writes invalidate the affected collection AND the Overview status (a config
// change can move the aggregate light). Reads are gated by auth + a present id.
// ===========================================================================

// ---- Endpoints -------------------------------------------------------------

export function useEndpoints(profileId: string | undefined, enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.endpoints(profileId ?? ''),
    queryFn: ({ signal }) => listEndpoints(profileId as string, signal),
    enabled: enabled && !!profileId,
  });
}

/** Recent check series for an endpoint — drives the pill + latency sparkline. */
export function useChecks(endpointId: string, enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.checks(endpointId),
    queryFn: ({ signal }) => listChecks(endpointId, signal),
    enabled,
    refetchInterval: enabled ? 30_000 : false,
  });
}

function useEndpointInvalidation(profileId: string) {
  const qc = useQueryClient();
  return () => {
    void qc.invalidateQueries({ queryKey: queryKeys.endpoints(profileId) });
    void qc.invalidateQueries({ queryKey: queryKeys.status });
  };
}

export function useCreateEndpoint(profileId: string) {
  const invalidate = useEndpointInvalidation(profileId);
  return useMutation({
    // A private endpoint sets its write-only credential in a follow-up call
    // once the endpoint id exists (B2's dedicated credentials route).
    mutationFn: async (input: EndpointInput) => {
      const { credential, ...core } = input;
      const created = await createEndpoint(profileId, { ...core, credential });
      if (input.kind === 'private' && credential?.password) {
        await setEndpointCredential(created.id, credential);
      }
      return created;
    },
    onSuccess: invalidate,
  });
}

export function useUpdateEndpoint(profileId: string) {
  const invalidate = useEndpointInvalidation(profileId);
  return useMutation({
    mutationFn: async ({ id, input }: { id: string; input: EndpointInput }) => {
      const { credential, ...core } = input;
      const updated = await updateEndpoint(id, { ...core, credential });
      // Only push the credential when a new password was supplied (rotate);
      // otherwise the stored secret is left untouched (never round-tripped).
      if (input.kind === 'private' && credential?.password) {
        await setEndpointCredential(id, credential);
      }
      return updated;
    },
    onSuccess: invalidate,
  });
}

export function useDeleteEndpoint(profileId: string) {
  const invalidate = useEndpointInvalidation(profileId);
  return useMutation({
    mutationFn: (id: string) => deleteEndpoint(id),
    onSuccess: invalidate,
  });
}

export function useCheckEndpointNow(profileId: string) {
  const qc = useQueryClient();
  const invalidate = useEndpointInvalidation(profileId);
  return useMutation({
    mutationFn: (id: string) => checkEndpointNow(id),
    onSuccess: (check) => {
      invalidate();
      void qc.invalidateQueries({ queryKey: queryKeys.checks(check.endpoint_id) });
    },
  });
}

// ---- Notification designs --------------------------------------------------

export function useNotifications(profileId: string | undefined, enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.notifications(profileId ?? ''),
    queryFn: ({ signal }) => listNotifications(profileId as string, signal),
    enabled: enabled && !!profileId,
  });
}

function useNotificationInvalidation(profileId: string) {
  const qc = useQueryClient();
  return () => void qc.invalidateQueries({ queryKey: queryKeys.notifications(profileId) });
}

export function useCreateNotification(profileId: string) {
  const invalidate = useNotificationInvalidation(profileId);
  return useMutation({
    mutationFn: (input: NotificationInput) => createNotification(profileId, input),
    onSuccess: invalidate,
  });
}

export function useUpdateNotification(profileId: string) {
  const invalidate = useNotificationInvalidation(profileId);
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: NotificationInput }) => updateNotification(id, input),
    onSuccess: invalidate,
  });
}

export function useDeleteNotification(profileId: string) {
  const invalidate = useNotificationInvalidation(profileId);
  return useMutation({
    mutationFn: (id: string) => deleteNotification(id),
    onSuccess: invalidate,
  });
}

export function useTestNotification() {
  return useMutation({ mutationFn: (id: string) => testNotification(id) });
}

/**
 * Live server-side render preview (C1). Keyed on the (already-debounced) draft
 * so each settled edit produces one request. Never retried — the designer
 * falls back to a local render when the route is a stub or errors.
 */
export function useNotificationPreview(
  profileId: string,
  draft: {
    channel: NotificationInput['channel'];
    subject_template: string;
    body_template: string;
    vars?: Record<string, string>;
  },
  enabled: boolean,
) {
  return useQuery({
    queryKey: [
      ...queryKeys.notifications(profileId),
      'preview',
      draft.channel,
      draft.subject_template,
      draft.body_template,
      draft.vars,
    ],
    queryFn: ({ signal }) => previewNotification(profileId, draft, signal),
    enabled,
    retry: false,
    staleTime: 60_000,
  });
}

// ---- Platform actions (admin-gated) ----------------------------------------

export function useActions(profileId: string | undefined, enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.actions(profileId ?? ''),
    queryFn: ({ signal }) => listActions(profileId as string, signal),
    enabled: enabled && !!profileId,
  });
}

function useActionInvalidation(profileId: string) {
  const qc = useQueryClient();
  return () => void qc.invalidateQueries({ queryKey: queryKeys.actions(profileId) });
}

export function useCreateAction(profileId: string) {
  const invalidate = useActionInvalidation(profileId);
  return useMutation({
    mutationFn: (input: ActionInput) => createAction(profileId, input),
    onSuccess: invalidate,
  });
}

export function useUpdateAction(profileId: string) {
  const invalidate = useActionInvalidation(profileId);
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: ActionInput }) => updateAction(id, input),
    onSuccess: invalidate,
  });
}

export function useDeleteAction(profileId: string) {
  const invalidate = useActionInvalidation(profileId);
  return useMutation({
    mutationFn: (id: string) => deleteAction(id),
    onSuccess: invalidate,
  });
}

export function useApproveAction(profileId: string) {
  const invalidate = useActionInvalidation(profileId);
  return useMutation({
    mutationFn: ({ id, approve }: { id: string; approve: boolean }) =>
      approve ? approveAction(id) : unapproveAction(id),
    onSuccess: invalidate,
  });
}
