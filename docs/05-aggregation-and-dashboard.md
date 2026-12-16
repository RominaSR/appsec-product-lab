# 05 · Aggregation in PostgreSQL and Grafana dashboard

Four tools, four report formats, four severity scales. `pipeline/` turns them into **one normalised model**, applies **one prioritisation policy**, stores the result in **PostgreSQL** and shows it in **Grafana**.

## Design (object-oriented Python)

| Module | Responsibility | OOP idea |
| --- | --- | --- |
| `models.py` | `Finding`, `Severity`, `Category` | dataclass, Enum, computed property (`fingerprint`) |
| `parsers.py` | abstract `Parser` + `SemgrepParser`, `SonarQubeParser`, `ZapParser`, `GrypeParser` | inheritance, polymorphism: callers only use `parse_file()` |
| `prioritization.py` | `Prioritizer`: KEV or confirmed exploitation → P1, then EPSS × severity, then severity; SLA per priority | business policy in one place, configurable thresholds |
| `repository.py` | `FindingRepository`: all SQL, parameterised, idempotent upsert | repository pattern |

Adding a fifth tool (Trivy, Checkov, CodeQL) means writing one new `Parser` subclass.

## Prioritisation policy

| Priority | Rule | SLA |
| --- | --- | --- |
| P1 | In CISA KEV, or confirmed by manual exploitation (`triage.json`), or Critical code finding, or High/Critical dependency with EPSS ≥ 10 % or percentile ≥ 90 | 7 days |
| P2 | Other High/Critical | 30 days |
| P3 | Medium | 90 days |
| P4 | Low / informational | 180 days |

A Negligible libc CVE with a 5.8 % EPSS stays P4: one indicator alone never decides.

## Database

- `scan_run`: one row per imported report.
- `finding`: one row per normalised finding; `fingerprint` is unique, so re-importing the same report updates rows instead of duplicating them.
- `v_finding_sla`: due date and SLA status (on track / due soon / overdue / closed).
- `v_code_correlation`: code locations reported by more than one tool.

## Dashboard

Provisioned from `pipeline/grafana/provisioning/` ("dashboards as code"): open P1–P4, findings by tool and severity, category × priority heatmap, SLA tracking, dependencies ranked by EPSS, multi-tool correlation. Grafana connects with a read-only database role.

## Run it

```powershell
cd pipeline
Copy-Item .env.example .env   # then set your own passwords
docker compose up -d          # PostgreSQL + Grafana on 127.0.0.1
docker compose run --rm aggregator ingest --semgrep /reports/semgrep.json --sonarqube /reports/sonarqube-issues.json --zap /reports/zap-full.json --grype /reports/grype.json --triage /app/triage.json
```

Grafana: <http://localhost:3001>. Tests: `pytest` in `pipeline/aggregator` (the database test runs when `TEST_DATABASE_URL` is set).

## Results on the lab

| Source | Findings imported | P1 | P2 | P3 | P4 |
| --- | --- | --- | --- | --- | --- |
| Semgrep | 14 | 2 | 2 | 10 | 0 |
| SonarQube (security only) | 14 | 2 | 6 | 2 | 4 |
| ZAP full scan (in scope) | 46 | 2 | 0 | 11 | 29 |
| Grype | 162 | 6 | 65 | 67 | 23 |
| **Total** | **236** | **12** | **73** | **90** | **56** |

Re-importing the same reports adds no rows (fingerprint + `ON CONFLICT`). ZAP's 46 instances collapse to 42 rows and Grype's 162 matches to 161 after deduplication.

What the numbers say:

- **12 P1** out of 236: the policy turns a wall of alerts into a short, defensible list. Two P1 come from human triage (F-003, F-004), not from a score.
- **Dependencies dominate** the heatmap (161 of 236): most of the risk is in code nobody in the team wrote.
- **Top EPSS**: lodash 2.4.2 (CVE-2021-23337, 20.6 %), moment 2.0.0 (CVE-2016-4055, 10.2 %), jsonwebtoken 0.1.0 / 0.4.0 (CVE-2015-9235, 8.4 %).
- **Only one code location** is reported by two tools (`routes/userProfile.ts:65`, Semgrep + SonarQube): tool overlap is low, as in [03](03-sast-comparison.md).
- **Top CWE**: CWE-400 (uncontrolled resource consumption), then CWE-787, CWE-22, CWE-693.

| Evidence | |
| --- | --- |
| Stack running | [67](../evidence/67_compose_up_postgres_grafana.png), [68](../evidence/68_compose_ps_healthy.png) |
| SonarQube export through its API | [69](../evidence/69_sonarqube_api_export_48_issues.png) |
| Aggregator build and import | [74](../evidence/74_aggregator_image_build.png), [73](../evidence/73_aggregator_ingest_summary.png) |
| SQL queries | [70](../evidence/70_sql_by_priority_and_top_epss.png), [71](../evidence/71_sql_sla_view_p1.png), [72](../evidence/72_sql_join_scan_runs.png) |
| Unit tests | [75](../evidence/75_pytest_7_passed_1_skipped.png) |
| Grafana | [76](../evidence/76_grafana_dashboard_overview.png), [77](../evidence/77_grafana_sla_epss_correlation.png), [78](../evidence/78_grafana_heatmap_sql_query.png), [80](../evidence/80_grafana_top_cwe_bar.png) |
