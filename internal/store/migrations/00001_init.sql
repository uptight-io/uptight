-- +goose Up
CREATE TABLE checks (id bigint GENERATED ALWAYS AS IDENTITY UNIQUE, name text PRIMARY KEY, type text NOT NULL,
  env text NOT NULL, severity text NOT NULL, owner text NOT NULL DEFAULT 'git', spec jsonb NOT NULL,
  created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL, retired_at timestamptz);
CREATE TABLE results (time timestamptz NOT NULL, check_id bigint NOT NULL, status smallint NOT NULL,
  latency_ms integer NOT NULL, message text, detail jsonb) PARTITION BY RANGE (time);
CREATE INDEX results_check_time ON results (check_id, time DESC);
CREATE TABLE results_hourly (bucket timestamptz NOT NULL, check_id bigint NOT NULL, total int NOT NULL,
  up int NOT NULL, warning int NOT NULL, down int NOT NULL, avg_ms int NOT NULL, min_ms int NOT NULL, max_ms int NOT NULL,
  PRIMARY KEY (check_id, bucket)) PARTITION BY RANGE (bucket);
CREATE TABLE check_state (check_name text PRIMARY KEY REFERENCES checks(name), status smallint NOT NULL,
  candidate smallint NOT NULL, streak int NOT NULL, since timestamptz, last_result_at timestamptz, last_message text NOT NULL DEFAULT '');
CREATE TABLE incidents (id bigserial PRIMARY KEY, check_name text NOT NULL REFERENCES checks(name), level smallint NOT NULL,
  opened_at timestamptz NOT NULL, resolved_at timestamptz, acked_at timestamptz, acked_by text, message text NOT NULL,
  channels text[] NOT NULL, remind_every interval, last_notified_at timestamptz NOT NULL);
CREATE UNIQUE INDEX incidents_one_open ON incidents (check_name) WHERE resolved_at IS NULL;
CREATE TABLE outbox (id bigserial PRIMARY KEY, incident_id bigint NOT NULL REFERENCES incidents(id), channel text NOT NULL,
  event text NOT NULL, payload jsonb NOT NULL, status text NOT NULL DEFAULT 'pending', attempts int NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL, last_error text, created_at timestamptz NOT NULL, sent_at timestamptz);
CREATE INDEX outbox_due ON outbox (next_attempt_at) WHERE status = 'pending';
CREATE TABLE config_revisions (id bigserial PRIMARY KEY, revision text NOT NULL, applied boolean NOT NULL,
  problems text[] NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL);

-- +goose Down
DROP TABLE config_revisions;
DROP TABLE outbox;
DROP TABLE incidents;
DROP TABLE check_state;
DROP TABLE results_hourly;
DROP TABLE results;
DROP TABLE checks;
