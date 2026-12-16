-- +goose Up
ALTER TABLE devices ADD COLUMN scan_mode TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS scan_exclusions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL UNIQUE,
    target_type TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT '',
    scan_mode TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_scan_exclusions_mac ON scan_exclusions(mac);
CREATE INDEX IF NOT EXISTS idx_scan_exclusions_target ON scan_exclusions(target);

-- +goose Down
DROP INDEX IF EXISTS idx_scan_exclusions_target;
DROP INDEX IF EXISTS idx_scan_exclusions_mac;
DROP TABLE IF EXISTS scan_exclusions;
ALTER TABLE devices DROP COLUMN scan_mode;
