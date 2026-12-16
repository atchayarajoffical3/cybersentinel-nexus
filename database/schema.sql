
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS analyst_decisions (
    decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (
        decision IN ('APPROVED', 'REJECTED')
    ),
    analyst TEXT NOT NULL,
    decision_time TEXT NOT NULL,
    response_status TEXT NOT NULL DEFAULT 'SIMULATED',
    FOREIGN KEY (incident_id)
        REFERENCES incidents (incident_id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS incident_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    event_timestamp TEXT,
    source_ip TEXT,
    username TEXT,
    event_type TEXT,
    asset TEXT,
    FOREIGN KEY (incident_id)
        REFERENCES incidents (incident_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incidents_created_at
ON incidents(created_at);

CREATE INDEX IF NOT EXISTS idx_decisions_incident_id
ON analyst_decisions(incident_id);

CREATE INDEX IF NOT EXISTS idx_events_incident_id
ON incident_events(incident_id);
