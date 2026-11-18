-- +goose Up
-- Ad-hoc maintenance windows (0.7.0): opened through the API (deploy jobs)
-- or the UI, ended early or by expiry. Their announcements are outbox rows
-- owned by the window. The new owner CHECK and the new FK are NOT VALID:
-- every existing row satisfies the CHECK by the constraint it replaces, and
-- the new column is all NULL, so neither scans outbox. The partial index
-- below still reads outbox once (about a second per million rows) under
-- the ACCESS EXCLUSIVE lock; notifications wait for it.
SET LOCAL lock_timeout = '5s';
CREATE TABLE maintenance_windows (id bigserial PRIMARY KEY,
  targets jsonb NOT NULL, reason text NOT NULL DEFAULT '',
  starts_at timestamptz NOT NULL, ends_at timestamptz NOT NULL CHECK (ends_at > starts_at),
  created_by text NOT NULL, source text NOT NULL CHECK (source IN ('api','ui')),
  announce text[] NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL,
  ended_at timestamptz, ended_by text, expired boolean NOT NULL DEFAULT false,
  CONSTRAINT maintenance_windows_expired CHECK (NOT expired OR ended_at IS NOT NULL));
CREATE INDEX maintenance_windows_live ON maintenance_windows (ends_at) WHERE ended_at IS NULL;
CREATE INDEX maintenance_windows_recent ON maintenance_windows ((COALESCE(ended_at, ends_at)) DESC);
ALTER TABLE outbox ADD COLUMN maintenance_window_id bigint,
  ADD CONSTRAINT outbox_maintenance_window_fk FOREIGN KEY (maintenance_window_id)
    REFERENCES maintenance_windows(id) NOT VALID,
  DROP CONSTRAINT outbox_one_owner,
  ADD CONSTRAINT outbox_one_owner CHECK (num_nonnulls(incident_id, group_id, maintenance_window_id) = 1) NOT VALID;
CREATE INDEX outbox_maintenance_window ON outbox (maintenance_window_id, id) WHERE maintenance_window_id IS NOT NULL;

-- +goose Down
SET LOCAL lock_timeout = '5s';
DELETE FROM outbox WHERE maintenance_window_id IS NOT NULL;
DROP INDEX outbox_maintenance_window;
ALTER TABLE outbox DROP CONSTRAINT outbox_one_owner, DROP COLUMN maintenance_window_id,
  ADD CONSTRAINT outbox_one_owner CHECK ((incident_id IS NULL) <> (group_id IS NULL)) NOT VALID;
DROP TABLE maintenance_windows;
