-- 0003_checks_outages.sql — the monitoring time series + derived outages.
-- checks is an append-only series of probe results written by Lane B's engine.
-- outages is derived: an open outage is created when an endpoint goes down and
-- closed when it recovers. The Overview traffic light (see README) is computed
-- from open outages and how long they have been open.

DO $$ BEGIN
    CREATE TYPE check_status AS ENUM ('up', 'down');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS checks (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    status      check_status NOT NULL,
    status_code INTEGER,
    latency_ms  INTEGER,
    error       TEXT
);

CREATE INDEX IF NOT EXISTS idx_checks_endpoint_time ON checks (endpoint_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS outages (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at    TIMESTAMPTZ,
    is_open     BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE INDEX IF NOT EXISTS idx_outages_endpoint ON outages (endpoint_id);
CREATE INDEX IF NOT EXISTS idx_outages_open ON outages (endpoint_id, is_open);
-- At most one open outage per endpoint (derived-state invariant for Lane B).
CREATE UNIQUE INDEX IF NOT EXISTS uq_outages_one_open
    ON outages (endpoint_id) WHERE is_open;
