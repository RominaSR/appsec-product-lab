import os
from pathlib import Path

import pytest

from appsec_aggregator.models import Category, Severity
from appsec_aggregator.parsers import GrypeParser, SemgrepParser, SonarQubeParser, ZapParser
from appsec_aggregator.prioritization import Prioritizer

FIX = Path(__file__).parent / "fixtures"


def test_severity_mapping_is_case_insensitive():
    assert Severity.from_label("ERROR") is Severity.HIGH
    assert Severity.from_label("Blocker") is Severity.CRITICAL
    assert Severity.from_label(None) is Severity.INFO


def test_semgrep_parser_normalises_path_and_cwe():
    findings = SemgrepParser().parse_file(FIX / "semgrep.json")
    assert findings[0].location == "routes/login.ts"
    assert findings[0].cwe == "CWE-89"
    assert findings[1].cwe == "CWE-601"


def test_sonarqube_keeps_security_issues_only():
    findings = SonarQubeParser().parse_file(FIX / "sonarqube.json")
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].location == "lib/insecurity.ts"


def test_zap_drops_out_of_scope_hosts_and_deduplicates():
    findings = ZapParser(in_scope_host="juice-shop").parse_file(FIX / "zap.json")
    assert [f.title for f in findings] == ["External Redirect"]   # github.com cookie dropped, 2 instances -> 1
    assert findings[0].location == "/redirect"


def test_grype_reads_epss_and_cve_alias():
    findings = GrypeParser().parse_file(FIX / "grype.json")
    assert findings[0].cve == "CVE-2015-9235"
    assert findings[0].epss == pytest.approx(0.059)
    assert findings[0].category is Category.DEPENDENCY


def test_prioritization_policy():
    p = Prioritizer(confirmed={("routes/login.ts", 34)})
    semgrep = p.apply(SemgrepParser().parse_file(FIX / "semgrep.json"))
    grype = p.apply(GrypeParser().parse_file(FIX / "grype.json"))
    assert semgrep[0].priority == "P1"      # confirmed by exploitation (F-003)
    assert semgrep[1].priority == "P3"      # WARNING, not confirmed
    assert grype[0].priority == "P1"        # Critical + EPSS percentile 93
    assert grype[1].priority == "P4"        # Negligible: high EPSS alone is not enough
    assert grype[0].sla_days == 7


def test_fingerprint_is_stable():
    a = SemgrepParser().parse_file(FIX / "semgrep.json")[0]
    b = SemgrepParser().parse_file(FIX / "semgrep.json")[0]
    assert a.fingerprint == b.fingerprint


@pytest.mark.skipif("TEST_DATABASE_URL" not in os.environ, reason="needs PostgreSQL")
def test_reimport_does_not_duplicate():
    from appsec_aggregator.repository import FindingRepository
    repo = FindingRepository(os.environ["TEST_DATABASE_URL"])
    schema = Path(__file__).parents[2] / "db" / "schema.sql"
    repo.init_schema(schema)
    with repo.conn.cursor() as cur:
        cur.execute("TRUNCATE finding, scan_run RESTART IDENTITY CASCADE")
    repo.conn.commit()
    findings = Prioritizer().apply(SemgrepParser().parse_file(FIX / "semgrep.json"))
    for _ in range(2):
        repo.save(findings, repo.start_run("semgrep", "juice-shop", "semgrep.json"))
    with repo.conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM finding")
        assert cur.fetchone()[0] == 2
    repo.close()
