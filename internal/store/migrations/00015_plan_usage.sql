-- +goose Up
-- Host bands. plan_usage is the leader's last count of the hosts
-- this installation monitors against its license's host limit: one row,
-- written every maintain tick, and absent while the edition has no limit.
-- over_since is when the count first went over max_hosts (NULL within it),
-- kept across restarts and failovers so the 30-day grace is not reset. The
-- limit is soft: nothing reads this row to turn anything off.
CREATE TABLE plan_usage (singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  hosts int NOT NULL, max_hosts int NOT NULL, over_since timestamptz, checked_at timestamptz NOT NULL);

-- +goose Down
DROP TABLE plan_usage;
