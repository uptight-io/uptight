-- +goose Up
-- announced_at is when an incident's "opened" went out (at an unmuted open,
-- or when a held open was released); storm forming counts incidents
-- announced within the storm window, so the opens a mute or maintenance
-- window released together form a storm like live opens. The group_id index
-- serves the outbox claim's member ordering.
ALTER TABLE incidents ADD COLUMN announced_at timestamptz;
UPDATE incidents SET announced_at = opened_at WHERE held_event IS DISTINCT FROM 'opened';
CREATE INDEX incidents_type_announced ON incidents (type, announced_at DESC) WHERE resolved_at IS NULL;
CREATE INDEX incidents_group ON incidents (group_id) WHERE group_id IS NOT NULL;

-- +goose Down
DROP INDEX incidents_group;
DROP INDEX incidents_type_announced;
ALTER TABLE incidents DROP COLUMN announced_at;
