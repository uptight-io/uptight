-- +goose Up
-- ChannelHealth reads the newest row per channel and the recent failures on
-- every summary request; without these it sorts the whole outbox.
CREATE INDEX outbox_channel_id ON outbox (channel, id DESC);
CREATE INDEX outbox_failed_created ON outbox (created_at) WHERE status = 'failed';

-- +goose Down
DROP INDEX outbox_failed_created;
DROP INDEX outbox_channel_id;
