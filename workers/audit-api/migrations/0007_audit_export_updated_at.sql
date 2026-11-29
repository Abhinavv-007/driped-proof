ALTER TABLE audit_exports ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
UPDATE audit_exports SET updated_at = created_at;
CREATE INDEX audit_exports_stale_building ON audit_exports(state, updated_at);
