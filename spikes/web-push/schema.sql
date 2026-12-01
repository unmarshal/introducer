-- Standalone, single-deployment, SQLite >= 3.38. Set pragmas on every connection.
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;

-- IDs are random per row generation, so a stale send result cannot delete a
-- replacement row. No cross-mode endpoint reuse: enforce under BEGIN IMMEDIATE.
-- All timestamps are UTC Unix seconds; key material below is decoded bytes.
CREATE TABLE broadcast_subscription (
    id              BLOB PRIMARY KEY CHECK (length(id) = 16),
    endpoint        TEXT NOT NULL UNIQUE CHECK (length(endpoint) BETWEEN 1 AND 2048),
    p256dh          BLOB NOT NULL CHECK (length(p256dh) = 65 AND substr(p256dh, 1, 1) = x'04'),
    auth_secret     BLOB NOT NULL CHECK (length(auth_secret) = 16),
    vapid_kid       TEXT NOT NULL CHECK (length(vapid_kid) BETWEEN 1 AND 32),
    management_hash BLOB NOT NULL UNIQUE CHECK (length(management_hash) = 32),
    leased_at       INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL CHECK (expires_at > leased_at AND expires_at <= leased_at + 2592000),
    last_digest_at  INTEGER
) STRICT;
CREATE INDEX broadcast_expiry ON broadcast_subscription(expires_at);

-- Target endpoints have no independent lease: each must have a live binding
-- to be usable. Delete orphans in the same transaction as cleanup/deletion.
CREATE TABLE target_subscription (
    id                 BLOB PRIMARY KEY CHECK (length(id) = 16),
    endpoint           TEXT NOT NULL UNIQUE CHECK (length(endpoint) BETWEEN 1 AND 2048),
    p256dh             BLOB NOT NULL CHECK (length(p256dh) = 65 AND substr(p256dh, 1, 1) = x'04'),
    auth_secret        BLOB NOT NULL CHECK (length(auth_secret) = 16),
    vapid_kid          TEXT NOT NULL CHECK (length(vapid_kid) BETWEEN 1 AND 32),
    management_hash    BLOB NOT NULL UNIQUE CHECK (length(management_hash) = 32),
    last_alert_slot    INTEGER CHECK (last_alert_slot % 900 = 0)
) STRICT;

CREATE TABLE target_binding (
    lookup_hash     BLOB PRIMARY KEY CHECK (length(lookup_hash) = 32),
    subscription_id BLOB NOT NULL REFERENCES target_subscription(id) ON DELETE CASCADE,
    bound_at        INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL CHECK (expires_at > bound_at AND expires_at <= bound_at + 1209600),
    triggered       INTEGER NOT NULL DEFAULT 0 CHECK (triggered IN (0, 1)),
    send_after      INTEGER CHECK (send_after IS NULL OR
                                   (triggered = 1 AND send_after > bound_at
                                   AND send_after < expires_at AND send_after % 900 = 0))
) STRICT;
CREATE INDEX target_by_subscription ON target_binding(subscription_id);
CREATE INDEX target_expiry ON target_binding(expires_at);
CREATE INDEX target_due ON target_binding(send_after) WHERE send_after IS NOT NULL;

-- A spend lives only through the proof's accepted UTC day. Keep only the exact
-- retry digest and original response expiry; neither is used as a relation.
CREATE TABLE registration_spend (
    nullifier       BLOB PRIMARY KEY CHECK (length(nullifier) = 32),
    request_hash    BLOB NOT NULL CHECK (length(request_hash) = 32),
    lease_expires   INTEGER NOT NULL,
    purge_at        INTEGER NOT NULL CHECK (purge_at % 86400 = 0)
) STRICT;
CREATE INDEX registration_spend_expiry ON registration_spend(purge_at);

CREATE VIEW live_broadcast AS
SELECT * FROM broadcast_subscription WHERE expires_at > unixepoch();

CREATE VIEW live_target_binding AS
SELECT * FROM target_binding WHERE expires_at > unixepoch();

-- Every read/send must enforce expiry even when cleanup is delayed. Each
-- minute and before checking capacity, in one write transaction:
-- DELETE FROM target_binding WHERE expires_at <= :now;
-- DELETE FROM target_subscription WHERE NOT EXISTS (
--   SELECT 1 FROM target_binding WHERE subscription_id = target_subscription.id
-- );
-- DELETE FROM broadcast_subscription WHERE expires_at <= :now;
-- DELETE FROM registration_spend WHERE purge_at <= :now;
-- DELETE is logical erasure; limit WAL/snapshot retention. No DB backups of
-- subscription, binding or spend state, and no request or per-endpoint logs.
