-- One row per scan import.
CREATE TABLE IF NOT EXISTS scan_run (
    id            SERIAL PRIMARY KEY,
    tool          TEXT NOT NULL,
    target        TEXT NOT NULL,
    source_file   TEXT,
    finding_count INTEGER,
    imported_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per normalised finding. fingerprint makes re-imports idempotent.
CREATE TABLE IF NOT EXISTS finding (
    id                SERIAL PRIMARY KEY,
    fingerprint       TEXT UNIQUE NOT NULL,
    scan_run_id       INTEGER REFERENCES scan_run(id),
    tool              TEXT NOT NULL,
    rule_id           TEXT NOT NULL,
    title             TEXT,
    category          TEXT NOT NULL CHECK (category IN ('code', 'web', 'dependency')),
    severity          TEXT NOT NULL,
    severity_rank     SMALLINT NOT NULL,
    location          TEXT,
    line              INTEGER,
    cwe               TEXT,
    cve               TEXT,
    component         TEXT,
    installed_version TEXT,
    fixed_version     TEXT,
    epss              DOUBLE PRECISION,
    epss_percentile   DOUBLE PRECISION,
    kev               BOOLEAN NOT NULL DEFAULT false,
    confirmed         BOOLEAN NOT NULL DEFAULT false,
    priority          TEXT NOT NULL CHECK (priority IN ('P1', 'P2', 'P3', 'P4')),
    sla_days          INTEGER NOT NULL,
    status            TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fixed', 'accepted', 'false_positive')),
    first_seen        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_finding_priority ON finding (priority);
CREATE INDEX IF NOT EXISTS idx_finding_tool ON finding (tool);

-- Due date and SLA status, computed rather than stored.
CREATE OR REPLACE VIEW v_finding_sla AS
SELECT f.*,
       f.first_seen + make_interval(days => f.sla_days) AS due_at,
       CASE WHEN f.status <> 'open' THEN 'closed'
            WHEN now() > f.first_seen + make_interval(days => f.sla_days) THEN 'overdue'
            WHEN now() > f.first_seen + make_interval(days => f.sla_days) - interval '3 days' THEN 'due soon'
            ELSE 'on track' END AS sla_status
FROM finding f;

-- Same file and line reported by more than one tool: stronger signal, merged in reports.
CREATE OR REPLACE VIEW v_code_correlation AS
SELECT location, line,
       string_agg(DISTINCT tool, ' + ' ORDER BY tool) AS tools,
       max(severity_rank) AS max_severity_rank,
       count(DISTINCT tool) AS tool_count
FROM finding
WHERE category = 'code'
GROUP BY location, line
HAVING count(DISTINCT tool) > 1;
