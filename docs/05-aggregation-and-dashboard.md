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
