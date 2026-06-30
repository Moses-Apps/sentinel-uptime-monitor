// Centralized query-key factory — the single source of truth for cache keys.
// Reads (useQuery) and writes (useMutation invalidation) MUST reference the
// same key here, so they can never drift.
export const queryKeys = {
  me: ['me'] as const,
  publicInfo: ['public-info'] as const,
  status: ['status'] as const,
  profiles: ['profiles'] as const,
  profile: (id: string) => ['profiles', id] as const,
  endpoints: (profileId: string) => ['profiles', profileId, 'endpoints'] as const,
  checks: (endpointId: string) => ['endpoints', endpointId, 'checks'] as const,
  notifications: (profileId: string) => ['profiles', profileId, 'notifications'] as const,
  actions: (profileId: string) => ['profiles', profileId, 'actions'] as const,
};
