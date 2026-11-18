-- +goose Up
-- ui_objects gains the maintenance and status_page kinds; status_notes holds
-- the incident notes of status pages (at most one active per page).
ALTER TABLE ui_objects DROP CONSTRAINT ui_objects_kind_check, ADD CONSTRAINT ui_objects_kind_check CHECK (kind IN ('check','channel','alert_rule','service','discovery_rule','tag_rule','maintenance','status_page'));
CREATE TABLE status_notes (id bigserial PRIMARY KEY, page text NOT NULL, level text NOT NULL CHECK (level IN ('info','degraded','outage')), message text NOT NULL, created_by text NOT NULL, created_at timestamptz NOT NULL, cleared_at timestamptz, cleared_by text);
CREATE UNIQUE INDEX status_notes_active ON status_notes (page) WHERE cleared_at IS NULL;
CREATE INDEX status_notes_page ON status_notes (page, id DESC);

-- +goose Down
DROP TABLE status_notes;
DELETE FROM ui_objects WHERE kind IN ('maintenance','status_page');
ALTER TABLE ui_objects DROP CONSTRAINT ui_objects_kind_check, ADD CONSTRAINT ui_objects_kind_check CHECK (kind IN ('check','channel','alert_rule','service','discovery_rule','tag_rule'));
