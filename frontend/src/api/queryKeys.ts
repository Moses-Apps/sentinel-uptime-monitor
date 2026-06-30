// Centralized query-key factory — the single source of truth for cache keys.
// Reads (useQuery) and writes (useMutation invalidation) MUST reference the
// same key here, so they can never drift.
export const queryKeys = {
  me: ['me'] as const,
  publicInfo: ['public-info'] as const,
  status: ['status'] as const,
  profiles: ['profiles'] as const,
  profile: (id: string) => ['profiles', id] as const,
};
