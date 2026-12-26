"""SQLite database schema definitions for CYBERSCOPE."""

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_input TEXT NOT NULL,
    normalized_target TEXT NOT NULL,
    target_type TEXT NOT NULL,
    hostname TEXT NOT NULL,
    profile TEXT NOT NULL,
    status TEXT NOT NULL,
    score INTEGER,
    grade TEXT,
    risk_level TEXT,
    critical_count INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    info_count INTEGER DEFAULT 0,
    confirmed_count INTEGER DEFAULT 0,
    indicator_count INTEGER DEFAULT 0,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    duration_sec REAL DEFAULT 0.0,
    authorized_by TEXT DEFAULT '',
    scope_note TEXT DEFAULT '',
    result_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_hostname ON scans(hostname);
CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    category TEXT NOT NULL,
    module TEXT NOT NULL,
    owasp_category TEXT DEFAULT '',
    cwe TEXT DEFAULT '',
    affected_asset TEXT DEFAULT '',
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    remediation TEXT NOT NULL,
    references_json TEXT DEFAULT '[]',
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    target TEXT DEFAULT '',
    actor TEXT DEFAULT '',
    details TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    ip_address TEXT DEFAULT '',
    asset_type TEXT DEFAULT 'subdomain',
    source TEXT DEFAULT '',
    first_seen TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_assets_scan_id ON assets(scan_id);
"""
