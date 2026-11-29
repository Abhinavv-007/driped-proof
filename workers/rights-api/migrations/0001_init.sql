CREATE TABLE requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  company_id TEXT NOT NULL,
  type TEXT NOT NULL,
  token TEXT NOT NULL,
  status TEXT NOT NULL,
  state_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  version INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX requests_user_token ON requests(user_id, token);
CREATE INDEX requests_user_updated ON requests(user_id, updated_at DESC);
CREATE UNIQUE INDEX requests_one_open_type
  ON requests(user_id, company_id, type)
  WHERE status <> 'closed';

CREATE TABLE request_events (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  event TEXT NOT NULL,
  at INTEGER NOT NULL,
  c TEXT,
  log_index INTEGER,
  receipt_json TEXT,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (request_id) REFERENCES requests(id) ON DELETE CASCADE,
  UNIQUE(user_id, request_id, event, at)
);

CREATE INDEX request_events_user_request ON request_events(user_id, request_id);

CREATE TABLE directory (
  id TEXT PRIMARY KEY,
  company TEXT NOT NULL,
  domains_json TEXT NOT NULL,
  channel_type TEXT NOT NULL,
  channel_value TEXT NOT NULL,
  identifier_kind TEXT NOT NULL,
  identifier_hint TEXT NOT NULL,
  source_url TEXT NOT NULL,
  last_checked TEXT NOT NULL,
  status TEXT NOT NULL
);

CREATE TABLE directory_flags (
  user_id TEXT NOT NULL,
  entry_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  note TEXT NOT NULL,
  last_flag_at INTEGER NOT NULL,
  PRIMARY KEY(user_id, entry_id)
);

CREATE TABLE push_subscriptions (
  user_id TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(user_id, endpoint)
);
