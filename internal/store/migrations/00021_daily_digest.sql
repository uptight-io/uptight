-- +goose Up
-- Daily digest runs: one row per local calendar day in the digest's timezone.
-- Outbox rows for a digest reference daily_digests(id); NOT VALID avoids
-- scanning existing outbox rows under the lock_timeout.
SET LOCAL lock_timeout = '5s';
CREATE TABLE daily_digests (
  id bigserial PRIMARY KEY,
  digest_date date NOT NULL UNIQUE,
  timezone text NOT NULL,
  scheduled_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  incidents int NOT NULL DEFAULT 0 CHECK (incidents >= 0),
  source_errors int NOT NULL DEFAULT 0 CHECK (source_errors >= 0),
  channels text[] NOT NULL DEFAULT '{}'
);
ALTER TABLE outbox ADD COLUMN digest_id bigint,
  ADD CONSTRAINT outbox_digest_fk FOREIGN KEY (digest_id)
    REFERENCES daily_digests(id) NOT VALID,
  DROP CONSTRAINT outbox_one_owner,
  ADD CONSTRAINT outbox_one_owner CHECK (num_nonnulls(incident_id, group_id, maintenance_window_id, digest_id) = 1) NOT VALID;
CREATE INDEX outbox_digest ON outbox (digest_id, id) WHERE digest_id IS NOT NULL;

-- +goose Down
SET LOCAL lock_timeout = '5s';
DELETE FROM outbox WHERE digest_id IS NOT NULL;
DROP INDEX outbox_digest;
ALTER TABLE outbox DROP CONSTRAINT outbox_one_owner, DROP COLUMN digest_id,
  ADD CONSTRAINT outbox_one_owner CHECK (num_nonnulls(incident_id, group_id, maintenance_window_id) = 1) NOT VALID;
DROP TABLE daily_digests;
