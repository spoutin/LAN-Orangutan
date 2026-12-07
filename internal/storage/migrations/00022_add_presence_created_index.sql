-- +goose Up
CREATE INDEX IF NOT EXISTS idx_presence_created_at ON device_presence_history(created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_presence_created_at;
