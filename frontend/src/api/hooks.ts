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
  type ProfileInput,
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

/** Overview traffic light. Gated by auth state and polled while mounted. */
export function useStatus(enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.status,
    queryFn: ({ signal }) => getStatus(signal),
    enabled,
    refetchInterval: enabled ? 15_000 : false,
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
