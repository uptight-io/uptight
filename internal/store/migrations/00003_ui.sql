-- +goose Up
CREATE TABLE ui_objects (id bigserial PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('check','channel','alert_rule','service','discovery_rule','tag_rule')),
  name text NOT NULL, spec text NOT NULL, version int NOT NULL DEFAULT 1,
  created_by text NOT NULL, created_at timestamptz NOT NULL, updated_by text NOT NULL, updated_at timestamptz NOT NULL,
  retired_at timestamptz, retired_by text, retired_reason text CHECK (retired_reason IN ('deleted','git')),
  superseded_file text, superseded_rev text, notice_dismissed_at timestamptz);
CREATE UNIQUE INDEX ui_objects_live ON ui_objects (kind, name) WHERE retired_at IS NULL;
CREATE TABLE mutes (id bigserial PRIMARY KEY, kind text NOT NULL CHECK (kind IN ('check','server','service','tag')),
  target text NOT NULL DEFAULT '', tags jsonb NOT NULL DEFAULT '{}', reason text NOT NULL DEFAULT '',
  starts_at timestamptz NOT NULL, ends_at timestamptz NOT NULL CHECK (ends_at > starts_at),
  created_by text NOT NULL, created_at timestamptz NOT NULL, ended_at timestamptz, ended_by text);
CREATE INDEX mutes_live ON mutes (ends_at) WHERE ended_at IS NULL;
ALTER TABLE incidents ADD COLUMN held_event text CHECK (held_event IN ('opened','escalated'));
CREATE INDEX incidents_opened ON incidents (opened_at DESC);
CREATE INDEX incidents_check_opened ON incidents (check_name, opened_at DESC);
CREATE INDEX outbox_incident ON outbox (incident_id, id);
CREATE TABLE incident_events (id bigserial PRIMARY KEY, incident_id bigint NOT NULL REFERENCES incidents(id),
  at timestamptz NOT NULL, kind text NOT NULL CHECK (kind IN ('opened','escalated','deescalated','resolved','acked','held','released')),
  level smallint NOT NULL, message text NOT NULL DEFAULT '', actor text NOT NULL DEFAULT '');
CREATE INDEX incident_events_incident ON incident_events (incident_id, id);
INSERT INTO incident_events (incident_id, at, kind, level, message) SELECT id, opened_at, 'opened', level, message FROM incidents;
INSERT INTO incident_events (incident_id, at, kind, level, message) SELECT id, resolved_at, 'resolved', level, message FROM incidents WHERE resolved_at IS NOT NULL;
CREATE TABLE audit_log (id bigserial PRIMARY KEY, at timestamptz NOT NULL, actor text NOT NULL, action text NOT NULL,
  target_kind text NOT NULL DEFAULT '', target text NOT NULL DEFAULT '', detail jsonb NOT NULL DEFAULT '{}');
CREATE INDEX audit_log_at ON audit_log (at DESC);
CREATE INDEX audit_log_target ON audit_log (target_kind, target, at DESC);

-- +goose Down
DROP INDEX audit_log_target;
DROP INDEX audit_log_at;
DROP TABLE audit_log;
DROP INDEX incident_events_incident;
DROP TABLE incident_events;
DROP INDEX outbox_incident;
DROP INDEX incidents_check_opened;
DROP INDEX incidents_opened;
ALTER TABLE incidents DROP COLUMN held_event;
DROP INDEX mutes_live;
DROP TABLE mutes;
DROP INDEX ui_objects_live;
DROP TABLE ui_objects;
