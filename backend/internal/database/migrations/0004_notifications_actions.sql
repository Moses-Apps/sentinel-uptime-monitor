-- 0004_notifications_actions.sql — notification designs + platform actions.
-- Both belong to a profile (altitude 3). notification_designs are the
-- per-channel message templates fired on up/down transitions (Lane C).
-- platform_actions are admin-gated Moses-Manager chat_prompt automations
-- fired on transitions (Lane D).

DO $$ BEGIN
    CREATE TYPE notification_channel AS ENUM ('email', 'webhook', 'in_app');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE notification_trigger AS ENUM ('down', 'up', 'both');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE action_trigger AS ENUM ('down', 'up');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS notification_designs (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    profile_id       UUID NOT NULL REFERENCES profiles (id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    channel          notification_channel NOT NULL DEFAULT 'in_app',
    subject_template TEXT NOT NULL DEFAULT '',
    body_template    TEXT NOT NULL DEFAULT '',
    trigger_on       notification_trigger NOT NULL DEFAULT 'both',
    target           JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_notification_designs_profile ON notification_designs (profile_id);

CREATE TABLE IF NOT EXISTS platform_actions (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    profile_id        UUID NOT NULL REFERENCES profiles (id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    action_type       TEXT NOT NULL DEFAULT 'chat_prompt',
    prompt_template   TEXT NOT NULL DEFAULT '',
    trigger_on        action_trigger NOT NULL DEFAULT 'down',
    is_admin_approved BOOLEAN NOT NULL DEFAULT FALSE,
    approved_by       TEXT,
    approved_at       TIMESTAMPTZ,
    is_enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_platform_actions_profile ON platform_actions (profile_id);
