-- 0007_tenant_only_scoping.sql — switch data scoping from per-USER to
-- TENANT-ONLY. Originally profiles (and, via FK, endpoints / notifications /
-- actions) plus the in-app notification feed were scoped by BOTH tenant_id and
-- owner_user_id (the OIDC subject), so each user — and the tenant-acting agent —
-- saw a separate bucket. Desired behavior: every authenticated user in the
-- tenant, AND tenant-scoped agent workspace-tool calls, share ONE space.
--
-- This migration is FORWARD-ONLY and SAFE on a populated database: dropping the
-- owner_user_id column keeps every existing row (no data loss) and simply merges
-- the previously-separated owner buckets into the shared tenant space. The
-- earlier numbered files are NOT edited (the runner is append-only).
--
-- DROP COLUMN auto-drops any index that referenced the column (idx_profiles_owner,
-- idx_profiles_selected, idx_in_app_owner), so we recreate tenant-only indexes
-- afterwards. Re-runnable: IF EXISTS / IF NOT EXISTS guards throughout.

-- profiles: drop per-user scoping, keep tenant scoping.
ALTER TABLE profiles DROP COLUMN IF EXISTS owner_user_id;

CREATE INDEX IF NOT EXISTS idx_profiles_tenant ON profiles (tenant_id);
CREATE INDEX IF NOT EXISTS idx_profiles_selected ON profiles (tenant_id, is_selected);

-- in_app_notifications: drop per-user scoping, keep tenant scoping.
ALTER TABLE in_app_notifications DROP COLUMN IF EXISTS owner_user_id;

CREATE INDEX IF NOT EXISTS idx_in_app_tenant
    ON in_app_notifications (tenant_id, created_at DESC);
