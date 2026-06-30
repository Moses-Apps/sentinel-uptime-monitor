-- 0005_notification_feed.sql — Lane C runtime tables (in-app feed + delivery
-- idempotency ledger). The notification_designs table itself ships in
-- 0004_notifications_actions.sql; this migration adds the two tables the
-- delivery dispatcher needs at runtime:
--
--   in_app_notifications  — the persisted "in_app" channel feed, surfaced at
--                           GET /api/v1/notifications, scoped per tenant+owner
--                           exactly like profiles.
--   notification_deliveries — an idempotency ledger keyed by
--                           (design_id, outage_id, transition). The UNIQUE
--                           constraint is what makes dispatch idempotent per
--                           outage transition and dedupes flapping: a second
--                           dispatch for the same outage transition collides
--                           and is skipped.
--
-- Additive + re-runnable (IF NOT EXISTS); does not edit any earlier file.

CREATE TABLE IF NOT EXISTS in_app_notifications (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT NOT NULL DEFAULT '',
    profile_id    UUID REFERENCES profiles (id) ON DELETE CASCADE,
    design_id     UUID REFERENCES notification_designs (id) ON DELETE SET NULL,
    endpoint_name TEXT NOT NULL DEFAULT '',
    transition    notification_trigger NOT NULL,
    subject       TEXT NOT NULL DEFAULT '',
    body          TEXT NOT NULL DEFAULT '',
    is_read       BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_in_app_owner
    ON in_app_notifications (tenant_id, owner_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    design_id   UUID NOT NULL REFERENCES notification_designs (id) ON DELETE CASCADE,
    outage_id   UUID NOT NULL,
    transition  notification_trigger NOT NULL,
    channel     notification_channel NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    detail      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Idempotency / flap-dedupe key: one delivery per design per outage transition.
CREATE UNIQUE INDEX IF NOT EXISTS uq_notification_deliveries
    ON notification_deliveries (design_id, outage_id, transition);
