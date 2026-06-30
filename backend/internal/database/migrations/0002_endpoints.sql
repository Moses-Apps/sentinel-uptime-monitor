-- 0002_endpoints.sql — Endpoints + their credentials (altitude 3).
-- An endpoint is a monitored URL belonging to a profile. endpoint_credentials
-- holds the at-rest-encrypted secret for private (keycloak_password) endpoints;
-- Lane B fills secret_ciphertext / secret_nonce via internal/cred (AES-256-GCM,
-- key from the SENTINEL_CRED_KEY app secret).
--
-- Enums are created with a guarded DO block so the migration is re-runnable;
-- downstream lanes extend an enum additively with `ALTER TYPE ... ADD VALUE`.

DO $$ BEGIN
    CREATE TYPE endpoint_kind AS ENUM ('public', 'private');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE cred_auth_type AS ENUM ('keycloak_password');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS endpoints (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    profile_id            UUID NOT NULL REFERENCES profiles (id) ON DELETE CASCADE,
    name                  TEXT NOT NULL,
    kind                  endpoint_kind NOT NULL DEFAULT 'public',
    url                   TEXT NOT NULL,
    method                TEXT NOT NULL DEFAULT 'GET',
    expected_status_codes INTEGER[] NOT NULL DEFAULT '{200}',
    expected_body_regex   TEXT,
    interval_seconds      INTEGER NOT NULL DEFAULT 60,
    timeout_seconds       INTEGER NOT NULL DEFAULT 10,
    request_headers       JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_endpoints_profile ON endpoints (profile_id);
CREATE INDEX IF NOT EXISTS idx_endpoints_enabled ON endpoints (profile_id, is_enabled);

CREATE TABLE IF NOT EXISTS endpoint_credentials (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id        UUID NOT NULL UNIQUE REFERENCES endpoints (id) ON DELETE CASCADE,
    auth_type          cred_auth_type NOT NULL DEFAULT 'keycloak_password',
    keycloak_issuer    TEXT NOT NULL DEFAULT '',
    keycloak_client_id TEXT NOT NULL DEFAULT '',
    username           TEXT NOT NULL DEFAULT '',
    secret_ciphertext  BYTEA,
    secret_nonce       BYTEA,
    token_cache        JSONB,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
