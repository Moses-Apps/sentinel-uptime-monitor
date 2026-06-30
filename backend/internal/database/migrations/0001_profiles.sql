-- 0001_profiles.sql — Notification Profiles (altitude 2 of the product).
-- A profile is a named container the user owns; the Overview traffic light
-- aggregates the profiles the user has selected. Owned per tenant AND per
-- OIDC subject (owner_user_id), mirroring the template's entries table.
--
-- Idempotent + re-runnable: CREATE TABLE/INDEX IF NOT EXISTS. Downstream
-- lanes (B/C/D) extend this schema additively with their own numbered
-- migrations; they MUST NOT edit this file.

CREATE TABLE IF NOT EXISTS profiles (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT NOT NULL DEFAULT '',
    name          TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    color         TEXT NOT NULL DEFAULT '#5B8DEF',
    is_selected   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_profiles_owner ON profiles (tenant_id, owner_user_id);
CREATE INDEX IF NOT EXISTS idx_profiles_selected ON profiles (tenant_id, owner_user_id, is_selected);
