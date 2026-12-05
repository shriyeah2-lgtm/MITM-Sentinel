-- SQLite Schema for MITM Sentinel

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    source_mode TEXT NOT NULL CHECK (source_mode IN ('REAL', 'SIMULATED')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    reasons TEXT NOT NULL DEFAULT '[]',
    source_ip TEXT,
    source_mac TEXT,
    target_host TEXT,
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity);
CREATE INDEX IF NOT EXISTS idx_events_source ON security_events(source_mode);

CREATE TABLE IF NOT EXISTS arp_mappings (
    ip_address TEXT NOT NULL,
    mac_address TEXT NOT NULL,
    vendor_or_role TEXT DEFAULT '',
    is_gateway INTEGER NOT NULL DEFAULT 0,
    is_trusted INTEGER NOT NULL DEFAULT 0,
    source_mode TEXT NOT NULL CHECK (source_mode IN ('REAL', 'SIMULATED')),
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    change_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ip_address, source_mode)
);

CREATE TABLE IF NOT EXISTS dns_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    domain TEXT NOT NULL,
    resolved_ips TEXT NOT NULL,
    expected_ips TEXT NOT NULL DEFAULT '[]',
    ttl INTEGER,
    status TEXT NOT NULL,
    source_mode TEXT NOT NULL CHECK (source_mode IN ('REAL', 'SIMULATED')),
    notes TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_dns_timestamp ON dns_records(timestamp DESC);

CREATE TABLE IF NOT EXISTS tls_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,
    is_valid INTEGER NOT NULL,
    hostname_match INTEGER NOT NULL,
    chain_trusted INTEGER NOT NULL,
    issuer TEXT DEFAULT '',
    subject TEXT DEFAULT '',
    not_before TEXT DEFAULT '',
    not_after TEXT DEFAULT '',
    days_remaining INTEGER,
    sha256_fingerprint TEXT DEFAULT '',
    protocol_version TEXT DEFAULT '',
    cipher_suite TEXT DEFAULT '',
    error_reason TEXT DEFAULT '',
    source_mode TEXT NOT NULL CHECK (source_mode IN ('REAL', 'SIMULATED'))
);

CREATE INDEX IF NOT EXISTS idx_tls_timestamp ON tls_checks(timestamp DESC);

CREATE TABLE IF NOT EXISTS trusted_baselines (
    baseline_key TEXT PRIMARY KEY,
    baseline_value TEXT NOT NULL,
    verified_by_user INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
