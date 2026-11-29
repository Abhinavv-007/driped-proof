ALTER TABLE audit_events ADD COLUMN dek_generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE subject_erasures ADD COLUMN dek_generation INTEGER NOT NULL DEFAULT 0;
UPDATE subject_erasures SET dek_generation = 1 WHERE dek_generation = 0;

ALTER TABLE wrapped_deks RENAME TO wrapped_deks_v1;
CREATE TABLE wrapped_deks (
  tenant_id TEXT NOT NULL,
  log_id TEXT NOT NULL,
  subject_key TEXT NOT NULL,
  dek_generation INTEGER NOT NULL,
  wrapped_dek BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, log_id, subject_key, dek_generation),
  FOREIGN KEY (tenant_id, log_id) REFERENCES logs(tenant_id, log_id) ON DELETE CASCADE
);
INSERT INTO wrapped_deks (tenant_id, log_id, subject_key, dek_generation, wrapped_dek, created_at)
SELECT tenant_id, log_id, subject_key, 0, wrapped_dek, created_at FROM wrapped_deks_v1;
DROP TABLE wrapped_deks_v1;
