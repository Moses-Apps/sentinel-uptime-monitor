-- 0006_platform_action_invocations.sql — Lane D runtime tables.
--
-- platform_actions (the admin-gated chat_prompt automations) ships in
-- 0004_notifications_actions.sql. This migration adds:
--
--   * a per-action rate-limit knob on platform_actions, and
--   * platform_action_invocations — the audit ledger. Every attempt to fire
--     an approved action records one row: who approved it, when it fired, the
--     rendered prompt, the outcome, and the platform invocation/conversation
--     reference returned by the platform-action mechanism.
--
-- The (action_id, outage_id, transition) UNIQUE index doubles as the
-- idempotency / flap-dedupe key — the same outage transition can only fire a
-- given action once, mirroring notification_deliveries in Lane C.
--
-- Additive + re-runnable (IF NOT EXISTS); does not edit any earlier file.

-- Per-action rate limit: max invocations allowed in a rolling 60-minute window.
-- 0 disables the limit. Default 5 keeps a flapping endpoint from spamming chats.
ALTER TABLE platform_actions
    ADD COLUMN IF NOT EXISTS rate_limit_per_hour INTEGER NOT NULL DEFAULT 5;

CREATE TABLE IF NOT EXISTS platform_action_invocations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action_id       UUID NOT NULL REFERENCES platform_actions (id) ON DELETE CASCADE,
    outage_id       UUID NOT NULL,
    transition      action_trigger NOT NULL,
    -- Snapshot of the approval recorded on the action at fire time, so the
    -- audit trail survives a later un-approval or re-approval by a different
    -- admin.
    approved_by     TEXT NOT NULL DEFAULT '',
    rendered_prompt TEXT NOT NULL DEFAULT '',
    -- invoked | failed | skipped | rate_limited | recorded
    status          TEXT NOT NULL DEFAULT 'pending',
    detail          TEXT NOT NULL DEFAULT '',
    -- platform invocation / conversation id returned by the action mechanism.
    invocation_ref  TEXT NOT NULL DEFAULT '',
    fired_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_action_invocations_action
    ON platform_action_invocations (action_id, fired_at DESC);

-- Idempotency / flap-dedupe key: one invocation per action per outage transition.
CREATE UNIQUE INDEX IF NOT EXISTS uq_action_invocations
    ON platform_action_invocations (action_id, outage_id, transition);
