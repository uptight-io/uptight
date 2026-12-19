-- +goose Up
-- Quiet resolve summaries combine multiple incidents resolved together
-- by an operator action (config change, discovery ignore, agent retire/revoke,
-- or source/retirement sweep) into one summary per channel.
SET LOCAL lock_timeout = '5s';
CREATE TABLE quiet_resolves (
  id bigserial PRIMARY KEY,
  cause text NOT NULL,
  target text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL,
  count int NOT NULL CHECK (count >= 0),
  channels text[] NOT NULL DEFAULT '{}'
);
ALTER TABLE incidents ADD COLUMN quiet_resolve_id bigint,
  ADD CONSTRAINT incidents_quiet_resolve_fk FOREIGN KEY (quiet_resolve_id)
    REFERENCES quiet_resolves(id) NOT VALID;
CREATE INDEX incidents_quiet_resolve ON incidents (quiet_resolve_id)
  WHERE quiet_resolve_id IS NOT NULL;
ALTER TABLE outbox ADD COLUMN quiet_resolve_id bigint,
  ADD CONSTRAINT outbox_quiet_resolve_fk FOREIGN KEY (quiet_resolve_id)
    REFERENCES quiet_resolves(id) NOT VALID,
  DROP CONSTRAINT outbox_one_owner,
  ADD CONSTRAINT outbox_one_owner CHECK (num_nonnulls(incident_id, group_id, maintenance_window_id, digest_id, quiet_resolve_id) = 1) NOT VALID;
CREATE INDEX outbox_quiet_resolve ON outbox (quiet_resolve_id, id)
  WHERE quiet_resolve_id IS NOT NULL;

-- +goose Down
SET LOCAL lock_timeout = '5s';
DELETE FROM outbox WHERE quiet_resolve_id IS NOT NULL;
UPDATE incidents SET quiet_resolve_id = NULL WHERE quiet_resolve_id IS NOT NULL;
DROP INDEX outbox_quiet_resolve;
ALTER TABLE outbox DROP CONSTRAINT outbox_one_owner, DROP CONSTRAINT outbox_quiet_resolve_fk,
  DROP COLUMN quiet_resolve_id,
  ADD CONSTRAINT outbox_one_owner CHECK (num_nonnulls(incident_id, group_id, maintenance_window_id, digest_id) = 1) NOT VALID;
DROP INDEX incidents_quiet_resolve;
ALTER TABLE incidents DROP CONSTRAINT incidents_quiet_resolve_fk, DROP COLUMN quiet_resolve_id;
DROP TABLE quiet_resolves;
