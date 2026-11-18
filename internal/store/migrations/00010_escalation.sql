-- +goose Up
-- Escalation chains and on-call overrides (0.5.0). incidents.escalations are
-- the chain names routed at open (unioned at level escalation, like
-- channels). escalation_chains holds the progress of one chain of one
-- incident or one storm group; escalation_sends its sent steps. The leader's
-- sweep advances chains and enqueues their outbox rows in one transaction.
SET LOCAL lock_timeout = '5s';
ALTER TABLE incidents ADD COLUMN escalations text[] NOT NULL DEFAULT '{}';
CREATE TABLE escalation_chains (id bigserial PRIMARY KEY,
  incident_id bigint REFERENCES incidents(id), group_id bigint REFERENCES alert_groups(id),
  escalation text NOT NULL, started_at timestamptz NOT NULL,
  next_step int NOT NULL DEFAULT 0, next_due_at timestamptz NOT NULL,
  paused_at timestamptz, pause_reason text CHECK (pause_reason IN ('level','hold','group')),
  done_at timestamptz, stop_reason text CHECK (stop_reason IN ('acked','resolved','finished','removed')),
  stopped_by text NOT NULL DEFAULT '',
  channels text[] NOT NULL DEFAULT '{}',
  CONSTRAINT escalation_chains_one_owner CHECK ((incident_id IS NULL) <> (group_id IS NULL)),
  CONSTRAINT escalation_chains_paused CHECK ((paused_at IS NULL) = (pause_reason IS NULL)),
  CONSTRAINT escalation_chains_done CHECK ((done_at IS NULL) = (stop_reason IS NULL)));
CREATE UNIQUE INDEX escalation_chains_incident ON escalation_chains (incident_id, escalation) WHERE incident_id IS NOT NULL;
CREATE UNIQUE INDEX escalation_chains_group ON escalation_chains (group_id, escalation) WHERE group_id IS NOT NULL;
CREATE INDEX escalation_chains_live ON escalation_chains (next_due_at) WHERE done_at IS NULL;
CREATE TABLE escalation_sends (id bigserial PRIMARY KEY, chain_id bigint NOT NULL REFERENCES escalation_chains(id),
  step int NOT NULL, repeat boolean NOT NULL DEFAULT false, at timestamptz NOT NULL, channels text[] NOT NULL);
CREATE INDEX escalation_sends_chain ON escalation_sends (chain_id, id);
CREATE TABLE oncall_overrides (id bigserial PRIMARY KEY, rotation text NOT NULL, channel text NOT NULL,
  starts_at timestamptz NOT NULL, ends_at timestamptz NOT NULL CHECK (ends_at > starts_at),
  reason text NOT NULL DEFAULT '', created_by text NOT NULL, created_at timestamptz NOT NULL,
  deleted_at timestamptz, deleted_by text);
CREATE INDEX oncall_overrides_live ON oncall_overrides (rotation, ends_at) WHERE deleted_at IS NULL;
ALTER TABLE incident_events DROP CONSTRAINT incident_events_kind_check, ADD CONSTRAINT incident_events_kind_check CHECK (kind IN ('opened','escalated','deescalated','resolved','acked','held','released','grouped','flapping','stable','escalation'));
ALTER TABLE ui_objects DROP CONSTRAINT ui_objects_kind_check, ADD CONSTRAINT ui_objects_kind_check CHECK (kind IN ('check','channel','alert_rule','service','discovery_rule','tag_rule','maintenance','status_page','escalation','oncall'));

-- +goose Down
SET LOCAL lock_timeout = '5s';
DELETE FROM ui_objects WHERE kind IN ('escalation','oncall');
ALTER TABLE ui_objects DROP CONSTRAINT ui_objects_kind_check, ADD CONSTRAINT ui_objects_kind_check CHECK (kind IN ('check','channel','alert_rule','service','discovery_rule','tag_rule','maintenance','status_page'));
DELETE FROM incident_events WHERE kind = 'escalation';
ALTER TABLE incident_events DROP CONSTRAINT incident_events_kind_check, ADD CONSTRAINT incident_events_kind_check CHECK (kind IN ('opened','escalated','deescalated','resolved','acked','held','released','grouped','flapping','stable'));
UPDATE outbox SET status = 'failed', last_error = 'downgraded' WHERE event = 'escalation' AND status = 'pending';
UPDATE outbox SET status = 'failed' WHERE status = 'cancelled';
DROP TABLE oncall_overrides;
DROP TABLE escalation_sends;
DROP TABLE escalation_chains;
ALTER TABLE incidents DROP COLUMN escalations;
