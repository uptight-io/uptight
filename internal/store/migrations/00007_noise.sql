-- +goose Up
-- alert_groups holds storm and flapping groups; a grouped incident points at
-- its group, and a group's own notifications are outbox rows it owns
-- (exactly one of incident_id and group_id is set). The check_state columns
-- record the confirmed state changes that flapping counts.
CREATE TABLE alert_groups (id bigserial PRIMARY KEY, kind text NOT NULL CHECK (kind IN ('storm','flapping')), check_type text NOT NULL DEFAULT '', tag_key text NOT NULL DEFAULT '', tag_value text NOT NULL DEFAULT '', check_name text, level smallint NOT NULL, channels text[] NOT NULL, opened_at timestamptz NOT NULL, last_member_at timestamptz NOT NULL, resolved_at timestamptz, announced boolean NOT NULL DEFAULT false);
ALTER TABLE incidents ADD COLUMN type text NOT NULL DEFAULT '', ADD COLUMN tags jsonb NOT NULL DEFAULT '{}', ADD COLUMN group_id bigint REFERENCES alert_groups(id);
CREATE INDEX incidents_type_opened ON incidents (type, opened_at DESC) WHERE resolved_at IS NULL;
CREATE INDEX alert_groups_open ON alert_groups (kind, check_type) WHERE resolved_at IS NULL;
ALTER TABLE outbox ALTER COLUMN incident_id DROP NOT NULL, ADD COLUMN group_id bigint REFERENCES alert_groups(id), ADD CONSTRAINT outbox_one_owner CHECK ((incident_id IS NULL) <> (group_id IS NULL));
CREATE INDEX outbox_group ON outbox (group_id, id) WHERE group_id IS NOT NULL;
ALTER TABLE incident_events DROP CONSTRAINT incident_events_kind_check, ADD CONSTRAINT incident_events_kind_check CHECK (kind IN ('opened','escalated','deescalated','resolved','acked','held','released','grouped','flapping','stable'));
ALTER TABLE check_state ADD COLUMN changes timestamptz[] NOT NULL DEFAULT '{}', ADD COLUMN flapping_since timestamptz;

-- +goose Down
DELETE FROM incident_events WHERE kind IN ('grouped','flapping','stable');
DELETE FROM outbox WHERE group_id IS NOT NULL;
ALTER TABLE check_state DROP COLUMN flapping_since, DROP COLUMN changes;
ALTER TABLE incident_events DROP CONSTRAINT incident_events_kind_check, ADD CONSTRAINT incident_events_kind_check CHECK (kind IN ('opened','escalated','deescalated','resolved','acked','held','released'));
DROP INDEX outbox_group;
ALTER TABLE outbox DROP CONSTRAINT outbox_one_owner, DROP COLUMN group_id, ALTER COLUMN incident_id SET NOT NULL;
DROP INDEX alert_groups_open;
DROP INDEX incidents_type_opened;
ALTER TABLE incidents DROP COLUMN group_id, DROP COLUMN tags, DROP COLUMN type;
DROP TABLE alert_groups;
