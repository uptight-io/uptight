-- +goose Up
-- HTTP phase timings (DNS, connect, TLS, wait, download in ms) and
-- downloaded body size (bytes), stored per run for every status (up included)
-- and averaged hourly in results_hourly. Nullable columns without a default are
-- catalog-only on the partitioned parents and all partitions (no rewrite);
-- lock_timeout fails fast rather than queueing result writes behind a long
-- reader.
SET LOCAL lock_timeout = '5s';
ALTER TABLE results
  ADD COLUMN dns_ms integer,
  ADD COLUMN connect_ms integer,
  ADD COLUMN tls_ms integer,
  ADD COLUMN wait_ms integer,
  ADD COLUMN download_ms integer,
  ADD COLUMN body_bytes bigint;
ALTER TABLE results_hourly
  ADD COLUMN avg_dns_ms integer,
  ADD COLUMN avg_connect_ms integer,
  ADD COLUMN avg_tls_ms integer,
  ADD COLUMN avg_wait_ms integer,
  ADD COLUMN avg_download_ms integer,
  ADD COLUMN avg_body_bytes bigint;

-- +goose Down
SET LOCAL lock_timeout = '5s';
ALTER TABLE results_hourly
  DROP COLUMN avg_body_bytes,
  DROP COLUMN avg_download_ms,
  DROP COLUMN avg_wait_ms,
  DROP COLUMN avg_tls_ms,
  DROP COLUMN avg_connect_ms,
  DROP COLUMN avg_dns_ms;
ALTER TABLE results
  DROP COLUMN body_bytes,
  DROP COLUMN download_ms,
  DROP COLUMN wait_ms,
  DROP COLUMN tls_ms,
  DROP COLUMN connect_ms,
  DROP COLUMN dns_ms;
