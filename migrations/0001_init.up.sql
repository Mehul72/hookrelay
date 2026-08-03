-- 0001_init: tenants, endpoints, events, deliveries, attempts, outbox, replay audit.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE tenants (
    id                  UUID PRIMARY KEY,
    name                TEXT        NOT NULL,
    -- SHA-256 of the plaintext API key. The plaintext is printed once at creation
    -- and never stored. Lookup is by exact hash, so no per-row work is needed.
    api_key_hash        BYTEA       NOT NULL,
    api_key_prefix      TEXT        NOT NULL,
    rate_limit_per_sec  INTEGER     NOT NULL CHECK (rate_limit_per_sec > 0),
    rate_limit_burst    INTEGER     NOT NULL CHECK (rate_limit_burst > 0),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT tenants_burst_ge_rate CHECK (rate_limit_burst >= rate_limit_per_sec)
);

-- Authentication does one lookup per request; this must be a unique index hit.
CREATE UNIQUE INDEX tenants_api_key_hash_key ON tenants (api_key_hash);

CREATE TABLE endpoints (
    id                  UUID PRIMARY KEY,
    tenant_id           UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    url                 TEXT        NOT NULL,
    description         TEXT        NOT NULL DEFAULT '',
    -- AES-256-GCM ciphertext of the HMAC signing secret; key from HOOKRELAY_MASTER_KEY.
    secret_ciphertext   BYTEA       NOT NULL,
    active              BOOLEAN     NOT NULL DEFAULT TRUE,
    rate_limit_per_sec  INTEGER     NOT NULL CHECK (rate_limit_per_sec > 0),
    rate_limit_burst    INTEGER     NOT NULL CHECK (rate_limit_burst > 0),
    max_attempts        INTEGER     NOT NULL CHECK (max_attempts > 0),
    max_retry_seconds   INTEGER     NOT NULL CHECK (max_retry_seconds > 0),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT endpoints_burst_ge_rate CHECK (rate_limit_burst >= rate_limit_per_sec)
);

CREATE INDEX endpoints_tenant_id_created_at_idx ON endpoints (tenant_id, created_at DESC);

CREATE TABLE events (
    id               UUID PRIMARY KEY,
    tenant_id        UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    endpoint_id      UUID        NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    event_type       TEXT        NOT NULL,
    payload          JSONB       NOT NULL,
    idempotency_key  TEXT,
    -- SHA-256 over length-delimited (endpoint_id, event_type, raw payload). Lets a replayed
    -- idempotency key with different content be rejected with 409 instead of
    -- silently returning an unrelated event.
    request_hash     BYTEA,
    correlation_id   TEXT        NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The uniqueness constraint IS the idempotency mechanism: concurrent inserts of the
-- same key race into this index and exactly one wins.
CREATE UNIQUE INDEX events_tenant_idempotency_key_uniq
    ON events (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX events_tenant_created_at_idx ON events (tenant_id, created_at DESC, id DESC);
CREATE INDEX events_endpoint_created_at_idx ON events (endpoint_id, created_at DESC);

CREATE TABLE deliveries (
    id                UUID PRIMARY KEY,
    event_id          UUID        NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    tenant_id         UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    endpoint_id       UUID        NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    state             TEXT        NOT NULL CHECK (state IN (
                          'queued','delivering','retry_scheduled',
                          'succeeded','dead_letter','cancelled')),
    attempt           INTEGER     NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    max_attempts      INTEGER     NOT NULL CHECK (max_attempts > 0),
    next_attempt_at   TIMESTAMPTZ,
    expires_at        TIMESTAMPTZ NOT NULL,
    lease_owner       TEXT,
    lease_expires_at  TIMESTAMPTZ,
    last_status_code  INTEGER,
    last_error        TEXT,
    replayed_from     UUID        REFERENCES deliveries (id) ON DELETE SET NULL,
    correlation_id    TEXT        NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at      TIMESTAMPTZ,
    -- A lease without an owner (or vice versa) would make the reclaim query ambiguous.
    CONSTRAINT deliveries_lease_pairing CHECK (
        (lease_owner IS NULL) = (lease_expires_at IS NULL))
);

-- Retry scheduler hot path: due retries ordered by time. Partial index keeps it tiny
-- relative to the table, which is dominated by terminal rows.
CREATE INDEX deliveries_due_retries_idx
    ON deliveries (next_attempt_at, id)
    WHERE state = 'retry_scheduled';

-- Lease reclaimer hot path: only rows actually in flight.
CREATE INDEX deliveries_expired_leases_idx
    ON deliveries (lease_expires_at)
    WHERE state = 'delivering';

-- Operations API listing and filtering.
CREATE INDEX deliveries_tenant_state_created_idx
    ON deliveries (tenant_id, state, created_at DESC, id DESC);
CREATE INDEX deliveries_event_id_idx ON deliveries (event_id);

-- Dead-letter listing.
CREATE INDEX deliveries_dead_letters_idx
    ON deliveries (tenant_id, created_at DESC, id DESC)
    WHERE state = 'dead_letter';

CREATE TABLE delivery_attempts (
    id              UUID PRIMARY KEY,
    delivery_id     UUID        NOT NULL REFERENCES deliveries (id) ON DELETE CASCADE,
    attempt_number  INTEGER     NOT NULL CHECK (attempt_number > 0),
    started_at      TIMESTAMPTZ NOT NULL,
    finished_at     TIMESTAMPTZ NOT NULL,
    duration_ms     INTEGER     NOT NULL,
    status_code     INTEGER,
    -- Bounded at write time by HOOKRELAY_RESPONSE_BODY_LIMIT; a hostile destination
    -- must not be able to fill the database.
    response_body   TEXT        NOT NULL DEFAULT '',
    error           TEXT,
    worker_id       TEXT        NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Makes attempt recording idempotent: a retried write of the same attempt collides
-- instead of duplicating history.
CREATE UNIQUE INDEX delivery_attempts_delivery_attempt_uniq
    ON delivery_attempts (delivery_id, attempt_number);

CREATE TABLE outbox (
    id            UUID PRIMARY KEY,
    -- Kafka partition key. Always the endpoint ID, so one endpoint's messages land
    -- on one partition and keep a predictable order.
    partition_key TEXT        NOT NULL,
    topic         TEXT        NOT NULL,
    payload       BYTEA       NOT NULL,
    headers       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- Guarantees two scheduler instances cannot enqueue the same durable retry
    -- schedule twice, independently of row locking.
    dedup_key     TEXT        NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at  TIMESTAMPTZ
);

CREATE UNIQUE INDEX outbox_dedup_key_uniq ON outbox (dedup_key);

-- Publisher hot path. Partial index over unpublished rows only: the table is
-- append-mostly and published rows are the overwhelming majority.
CREATE INDEX outbox_unpublished_idx
    ON outbox (created_at, id)
    WHERE published_at IS NULL;

CREATE TABLE replay_audit (
    id                   UUID PRIMARY KEY,
    original_delivery_id UUID        NOT NULL REFERENCES deliveries (id) ON DELETE CASCADE,
    new_delivery_id      UUID        NOT NULL REFERENCES deliveries (id) ON DELETE CASCADE,
    tenant_id            UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    triggered_by         TEXT        NOT NULL,
    reason               TEXT        NOT NULL DEFAULT '',
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX replay_audit_original_idx ON replay_audit (original_delivery_id, created_at DESC);
