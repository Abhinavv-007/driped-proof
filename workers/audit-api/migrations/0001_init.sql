CREATE TABLE tenants (
  tenant_id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE memberships (
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'auditor')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, user_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
);

CREATE TABLE logs (
  log_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('hosted', 'commit')),
  retention_days INTEGER NOT NULL CHECK (retention_days BETWEEN 365 AND 3650),
  test_mode INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
  UNIQUE (tenant_id, log_id)
);

CREATE TABLE api_keys (
  key_id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  tenant_id TEXT NOT NULL,
  log_id TEXT NOT NULL,
  label TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  FOREIGN KEY (tenant_id, log_id) REFERENCES logs(tenant_id, log_id) ON DELETE CASCADE
);

CREATE TABLE audit_events (
  tenant_id TEXT NOT NULL,
  log_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('hosted', 'commit')),
  commitment TEXT NOT NULL,
  event_ts INTEGER NOT NULL,
  actor TEXT,
  action TEXT,
  resource TEXT,
  source TEXT,
  seq INTEGER,
  subject_hash TEXT,
  status TEXT NOT NULL CHECK (status IN ('preparing', 'pending', 'integrated')),
  log_index INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, log_id, event_id),
  UNIQUE (tenant_id, log_id, log_index),
  FOREIGN KEY (tenant_id, log_id) REFERENCES logs(tenant_id, log_id) ON DELETE CASCADE
);

CREATE INDEX audit_events_search
  ON audit_events(tenant_id, log_id, event_ts, action, actor, resource);
CREATE INDEX audit_events_pending
  ON audit_events(status, created_at);
CREATE INDEX audit_events_source
  ON audit_events(tenant_id, log_id, source, seq);

CREATE TABLE heartbeat_gaps (
  tenant_id TEXT NOT NULL,
  log_id TEXT NOT NULL,
  source TEXT NOT NULL,
  baseline_ts INTEGER NOT NULL,
  detected_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, log_id, source),
  FOREIGN KEY (tenant_id, log_id) REFERENCES logs(tenant_id, log_id) ON DELETE CASCADE
);

CREATE TABLE wrapped_deks (
  tenant_id TEXT NOT NULL,
  log_id TEXT NOT NULL,
  subject_key TEXT NOT NULL,
  wrapped_dek BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, log_id, subject_key),
  FOREIGN KEY (tenant_id, log_id) REFERENCES logs(tenant_id, log_id) ON DELETE CASCADE
);

CREATE TABLE subject_erasures (
  tenant_id TEXT NOT NULL,
  log_id TEXT NOT NULL,
  subject_hash TEXT NOT NULL,
  scheduled_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('scheduled', 'destroyed')),
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, log_id, subject_hash),
  FOREIGN KEY (tenant_id, log_id) REFERENCES logs(tenant_id, log_id) ON DELETE CASCADE
);

CREATE TABLE alerts (
  alert_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  log_id TEXT NOT NULL,
  action TEXT NOT NULL,
  per_actor INTEGER NOT NULL,
  threshold INTEGER NOT NULL,
  window_seconds INTEGER NOT NULL,
  webhook_url TEXT NOT NULL,
  encrypted_secret BLOB NOT NULL,
  last_fired_window INTEGER,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  FOREIGN KEY (tenant_id, log_id) REFERENCES logs(tenant_id, log_id) ON DELETE CASCADE
);

CREATE TABLE alert_fires (
  alert_id TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (alert_id, window_start),
  FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE TABLE audit_exports (
  export_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  log_id TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('building', 'ready', 'failed', 'expired')),
  object_key TEXT,
  from_ts INTEGER,
  to_ts INTEGER,
  cursor TEXT,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (tenant_id, log_id) REFERENCES logs(tenant_id, log_id) ON DELETE CASCADE
);

CREATE TABLE rate_limits (
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (kind, subject)
);

CREATE TABLE ingest_dead_letters (
  tenant_id TEXT NOT NULL,
  log_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  attempts INTEGER NOT NULL,
  reported_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, log_id, event_id),
  FOREIGN KEY (tenant_id, log_id) REFERENCES logs(tenant_id, log_id) ON DELETE CASCADE
);
