DELETE FROM audit_events
WHERE mode = 'commit'
  AND rowid NOT IN (
    SELECT MIN(rowid)
    FROM audit_events
    WHERE mode = 'commit'
    GROUP BY tenant_id, log_id, commitment, event_ts / 1000
  );

CREATE UNIQUE INDEX audit_events_commit_idempotency
  ON audit_events(tenant_id, log_id, commitment, event_ts / 1000)
  WHERE mode = 'commit';
