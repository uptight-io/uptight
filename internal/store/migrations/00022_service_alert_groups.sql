-- +goose Up
-- Service alert groups (kind = 'service') combine open incidents of a service
-- with group_alerts: true into one alert, updating as checks fail or recover
-- and resolving when the last open member clears. Constant-default columns are
-- catalog-only; NOT VALID avoids scanning existing rows under lock_timeout.
SET LOCAL lock_timeout = '5s';
ALTER TABLE alert_groups
  ADD COLUMN service_name text NOT NULL DEFAULT '',
  ADD COLUMN service_display text NOT NULL DEFAULT '',
  ADD COLUMN service_status text NOT NULL DEFAULT '',
  ADD COLUMN service_total int NOT NULL DEFAULT 0 CHECK (service_total >= 0);
ALTER TABLE alert_groups DROP CONSTRAINT alert_groups_kind_check,
  ADD CONSTRAINT alert_groups_kind_check CHECK (kind IN ('storm','flapping','service')) NOT VALID;
CREATE UNIQUE INDEX alert_groups_service_open ON alert_groups (service_name)
  WHERE kind = 'service' AND resolved_at IS NULL;

-- +goose Down
SET LOCAL lock_timeout = '5s';
DELETE FROM escalation_sends WHERE chain_id IN (
  SELECT id FROM escalation_chains WHERE group_id IN (SELECT id FROM alert_groups WHERE kind = 'service')
);
DELETE FROM escalation_chains WHERE group_id IN (SELECT id FROM alert_groups WHERE kind = 'service');
DELETE FROM outbox WHERE group_id IN (SELECT id FROM alert_groups WHERE kind = 'service');
UPDATE incidents SET group_id = NULL WHERE group_id IN (SELECT id FROM alert_groups WHERE kind = 'service');
DELETE FROM alert_groups WHERE kind = 'service';
DROP INDEX alert_groups_service_open;
ALTER TABLE alert_groups DROP CONSTRAINT alert_groups_kind_check,
  ADD CONSTRAINT alert_groups_kind_check CHECK (kind IN ('storm','flapping')) NOT VALID;
ALTER TABLE alert_groups
  DROP COLUMN service_total,
  DROP COLUMN service_status,
  DROP COLUMN service_display,
  DROP COLUMN service_name;
