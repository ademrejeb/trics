-- TRICS schema v1. All timestamps are UTC RFC 3339 strings.

CREATE TABLE projects (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    root             TEXT NOT NULL UNIQUE,
    description      TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    last_indexed_at  TEXT,
    last_analysis_at TEXT
);

CREATE TABLE files (
    project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    path         TEXT NOT NULL,
    language     TEXT NOT NULL,
    hash         TEXT NOT NULL,
    size         INTEGER NOT NULL,
    lines        INTEGER NOT NULL,
    modified_at  TEXT NOT NULL,
    indexed_at   TEXT NOT NULL,
    parse_errors TEXT,
    PRIMARY KEY (project_id, path)
);

CREATE INDEX idx_files_hash ON files(project_id, hash);

CREATE TABLE file_analyses (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    path       TEXT NOT NULL,
    language   TEXT NOT NULL,
    data       TEXT NOT NULL,
    PRIMARY KEY (project_id, path)
);

CREATE TABLE symbols (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_path    TEXT NOT NULL,
    name         TEXT NOT NULL,
    kind         TEXT NOT NULL,
    visibility   TEXT NOT NULL,
    signature    TEXT NOT NULL DEFAULT '',
    start_line   INTEGER NOT NULL,
    start_column INTEGER NOT NULL,
    end_line     INTEGER NOT NULL,
    parent       TEXT,
    is_test      INTEGER NOT NULL DEFAULT 0,
    exported     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_symbols_project ON symbols(project_id);
CREATE INDEX idx_symbols_file ON symbols(project_id, file_path);
CREATE INDEX idx_symbols_name ON symbols(project_id, name COLLATE NOCASE);

CREATE TABLE graph_edges (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    from_path  TEXT NOT NULL,
    to_path    TEXT NOT NULL,
    kind       TEXT NOT NULL,
    confidence TEXT NOT NULL,
    symbol     TEXT,
    evidence   TEXT
);

CREATE INDEX idx_edges_project ON graph_edges(project_id);
CREATE INDEX idx_edges_from ON graph_edges(project_id, from_path);
CREATE INDEX idx_edges_to ON graph_edges(project_id, to_path);

CREATE TABLE findings (
    id                 TEXT PRIMARY KEY,
    project_id         TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    engine             TEXT NOT NULL,
    rule_id            TEXT NOT NULL,
    title              TEXT NOT NULL,
    description        TEXT NOT NULL DEFAULT '',
    severity           TEXT NOT NULL,
    confidence         TEXT NOT NULL,
    file_path          TEXT,
    line               INTEGER,
    column_no          INTEGER,
    end_line           INTEGER,
    evidence           TEXT NOT NULL DEFAULT '',
    remediation        TEXT NOT NULL DEFAULT '',
    refs               TEXT NOT NULL DEFAULT '[]',
    detected_at        TEXT NOT NULL,
    status             TEXT NOT NULL DEFAULT 'open',
    suppression_reason TEXT,
    fingerprint        TEXT NOT NULL,
    scope              TEXT,
    UNIQUE (project_id, fingerprint)
);

CREATE INDEX idx_findings_project ON findings(project_id);
CREATE INDEX idx_findings_engine ON findings(project_id, engine);
CREATE INDEX idx_findings_severity ON findings(project_id, severity);
CREATE INDEX idx_findings_status ON findings(project_id, status);

CREATE TABLE finding_suppressions (
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    reason      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (project_id, fingerprint)
);

CREATE TABLE dependency_packages (
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    ecosystem   TEXT NOT NULL,
    name        TEXT NOT NULL,
    version     TEXT NOT NULL,
    direct      INTEGER NOT NULL DEFAULT 0,
    source_file TEXT NOT NULL,
    PRIMARY KEY (project_id, ecosystem, name, version, source_file)
);

CREATE TABLE scan_runs (
    id            TEXT PRIMARY KEY,
    project_id    TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    engine        TEXT NOT NULL,
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    status        TEXT NOT NULL,
    finding_count INTEGER NOT NULL DEFAULT 0,
    metadata      TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_scans_project ON scan_runs(project_id, started_at DESC);

CREATE TABLE analysis_runs (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    mode        TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    status      TEXT NOT NULL,
    summary     TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_analysis_project ON analysis_runs(project_id, started_at DESC);

CREATE TABLE containers (
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    id          TEXT NOT NULL,
    name        TEXT NOT NULL,
    image       TEXT NOT NULL,
    state       TEXT NOT NULL,
    status      TEXT NOT NULL,
    sampled_at  TEXT,
    data        TEXT NOT NULL,
    PRIMARY KEY (project_id, id)
);

CREATE TABLE images (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    id         TEXT NOT NULL,
    data       TEXT NOT NULL,
    PRIMARY KEY (project_id, id)
);

CREATE TABLE compose_services (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    data       TEXT NOT NULL,
    PRIMARY KEY (project_id, name)
);

CREATE TABLE metric_samples (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    container_id TEXT NOT NULL,
    sampled_at   TEXT NOT NULL,
    cpu_percent  REAL NOT NULL,
    memory_used  INTEGER NOT NULL,
    memory_limit INTEGER NOT NULL,
    network_rx   INTEGER NOT NULL,
    network_tx   INTEGER NOT NULL
);

CREATE INDEX idx_samples_container ON metric_samples(project_id, container_id, sampled_at DESC);
CREATE INDEX idx_samples_time ON metric_samples(project_id, sampled_at DESC);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
