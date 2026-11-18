-- +goose Up
-- leader_lease is the single leader-election row; epoch is the fencing token.
CREATE TABLE leader_lease (name text PRIMARY KEY, holder text NOT NULL, node text NOT NULL, addr text NOT NULL, epoch bigint NOT NULL, acquired_at timestamptz NOT NULL, renewed_at timestamptz NOT NULL, expires_at timestamptz NOT NULL);
CREATE TABLE cluster_nodes (node text PRIMARY KEY, holder text NOT NULL, addr text NOT NULL, version text NOT NULL, role text NOT NULL CHECK (role IN ('leader','follower')), config_ok boolean NOT NULL, config_error text NOT NULL DEFAULT '', last_seen_at timestamptz NOT NULL);
ALTER TABLE outbox ADD COLUMN claim_epoch bigint;

-- +goose Down
ALTER TABLE outbox DROP COLUMN claim_epoch;
DROP TABLE cluster_nodes;
DROP TABLE leader_lease;
