"""Persistence in PostgreSQL. Re-importing the same report updates rows instead of duplicating them."""
from __future__ import annotations

from pathlib import Path

import psycopg

from .models import Finding

UPSERT = """
INSERT INTO finding (fingerprint, scan_run_id, tool, rule_id, title, category, severity, severity_rank,
                     location, line, cwe, cve, component, installed_version, fixed_version,
                     epss, epss_percentile, kev, confirmed, priority, sla_days)
VALUES (%(fingerprint)s, %(scan_run_id)s, %(tool)s, %(rule_id)s, %(title)s, %(category)s, %(severity)s,
        %(severity_rank)s, %(location)s, %(line)s, %(cwe)s, %(cve)s, %(component)s, %(installed_version)s,
        %(fixed_version)s, %(epss)s, %(epss_percentile)s, %(kev)s, %(confirmed)s, %(priority)s, %(sla_days)s)
ON CONFLICT (fingerprint) DO UPDATE SET
    scan_run_id = EXCLUDED.scan_run_id,
    last_seen   = now(),
    severity    = EXCLUDED.severity,
    severity_rank = EXCLUDED.severity_rank,
    epss        = EXCLUDED.epss,
    epss_percentile = EXCLUDED.epss_percentile,
    kev         = EXCLUDED.kev,
    confirmed   = EXCLUDED.confirmed,
    priority    = EXCLUDED.priority,
    sla_days    = EXCLUDED.sla_days
"""


class FindingRepository:
    """Wraps a PostgreSQL connection. Parameters are always passed separately from the SQL text."""

    def __init__(self, dsn: str):
        self.conn = psycopg.connect(dsn)

    def init_schema(self, schema_file: str | Path) -> None:
        with self.conn.cursor() as cur:
            cur.execute(Path(schema_file).read_text(encoding="utf-8"))
        self.conn.commit()

    def start_run(self, tool: str, target: str, source_file: str) -> int:
        with self.conn.cursor() as cur:
            cur.execute("INSERT INTO scan_run (tool, target, source_file) VALUES (%s, %s, %s) RETURNING id",
                        (tool, target, source_file))
            run_id = cur.fetchone()[0]
        self.conn.commit()
        return run_id

    def save(self, findings: list[Finding], run_id: int) -> int:
        rows = [{
            "fingerprint": f.fingerprint, "scan_run_id": run_id, "tool": f.tool, "rule_id": f.rule_id,
            "title": f.title, "category": f.category.value, "severity": f.severity.name,
            "severity_rank": f.severity.rank, "location": f.location, "line": f.line, "cwe": f.cwe,
            "cve": f.cve, "component": f.component, "installed_version": f.installed_version,
            "fixed_version": f.fixed_version, "epss": f.epss, "epss_percentile": f.epss_percentile,
            "kev": f.kev, "confirmed": f.confirmed, "priority": f.priority, "sla_days": f.sla_days,
        } for f in findings]
        with self.conn.cursor() as cur:
            cur.executemany(UPSERT, rows)
            cur.execute("UPDATE scan_run SET finding_count = %s WHERE id = %s", (len(rows), run_id))
        self.conn.commit()
        return len(rows)

    def summary(self) -> list[tuple]:
        with self.conn.cursor() as cur:
            cur.execute("""SELECT tool, priority, count(*) FROM finding
                           GROUP BY tool, priority ORDER BY tool, priority""")
            return cur.fetchall()

    def close(self) -> None:
        self.conn.close()
