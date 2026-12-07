-- Engine schema. Applied by the embedded migrator on startup.
CREATE TABLE IF NOT EXISTS engine_migrations (
    version    int PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scans (
    id             uuid PRIMARY KEY,
    target         text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    started_at     timestamptz NOT NULL,
    duration_ms    bigint NOT NULL DEFAULT 0,
    dependencies   int NOT NULL DEFAULT 0,
    findings       int NOT NULL DEFAULT 0,
    reachable      int NOT NULL DEFAULT 0,
    by_severity    jsonb NOT NULL DEFAULT '{}'::jsonb,
    by_source      jsonb NOT NULL DEFAULT '{}'::jsonb,
    warnings       jsonb NOT NULL DEFAULT '[]'::jsonb,
    engine_version text NOT NULL DEFAULT ''
);

ALTER TABLE scans ADD COLUMN IF NOT EXISTS reachability jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS coverage jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS reachability_states jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS schema_version int NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_scans_target ON scans (target, created_at DESC);

CREATE TABLE IF NOT EXISTS scan_dependencies (
    scan_id   uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ecosystem text NOT NULL,
    name      text NOT NULL,
    version   text NOT NULL,
    direct    boolean NOT NULL DEFAULT true,
    purl      text NOT NULL,
    PRIMARY KEY (scan_id, purl)
);

ALTER TABLE scan_dependencies ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS scan_edges (
    scan_id   uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    from_purl text NOT NULL,
    to_purl   text NOT NULL,
    PRIMARY KEY (scan_id, from_purl, to_purl)
);

CREATE TABLE IF NOT EXISTS findings (
    id           uuid PRIMARY KEY,
    target       text NOT NULL,
    fingerprint  text NOT NULL,
    source       text NOT NULL,
    type         text NOT NULL,
    title        text NOT NULL,
    description  text NOT NULL DEFAULT '',
    severity     text NOT NULL,
    priority     int NOT NULL DEFAULT 0,
    external_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
    cvss_score   double precision,
    cvss_vector  text NOT NULL DEFAULT '',
    fix_version  text NOT NULL DEFAULT '',
    reachable    boolean,
    reachability text NOT NULL DEFAULT '',
    package      jsonb,
    evidence     jsonb NOT NULL DEFAULT '{}'::jsonb,
    tool_version text NOT NULL DEFAULT '',
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (target, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_findings_target ON findings (target, severity);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings (target, fingerprint);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS reachability text NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS payload jsonb;

CREATE TABLE IF NOT EXISTS scan_findings (
    scan_id    uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    PRIMARY KEY (scan_id, finding_id)
);
