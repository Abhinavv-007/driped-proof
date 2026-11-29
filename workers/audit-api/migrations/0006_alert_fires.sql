DROP TABLE alert_fires;

CREATE TABLE alert_fires (
  alert_id TEXT NOT NULL,
  actor_key TEXT NOT NULL,
  window_from INTEGER NOT NULL,
  window_to INTEGER NOT NULL,
  fired_at INTEGER NOT NULL,
  PRIMARY KEY (alert_id, actor_key, window_from, window_to),
  FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE INDEX alert_fires_window
  ON alert_fires(alert_id, actor_key, window_to);

CREATE INDEX alert_fires_retention
  ON alert_fires(fired_at);
