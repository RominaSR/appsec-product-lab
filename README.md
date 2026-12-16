# AppSec product lab

A complete product-security workflow run end to end on a deliberately vulnerable application: threat model, manual testing, SAST, DAST, SBOM and SCA, prioritisation with CVSS, EPSS and KEV, then aggregation in PostgreSQL and a Grafana dashboard.

Target: [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) v20.5.0, running locally in Docker and bound to `127.0.0.1`.

![Product security workflow](docs/images/appsec-workflow.png)

## Results at a glance

| Stage | Tools | Result |
| --- | --- | --- |
| Threat model | STRIDE, Mermaid data-flow diagram | 3 trust boundaries, 15 threats, 8 observations |
| Manual testing | Browser DevTools, curl | IDOR and sensitive data in the JWT confirmed; DOM XSS and a null-byte filter bypass exploited |
| SAST | Semgrep (80 rules), SonarQube Community Build | 14 and 48 findings; **only 2 in common** |
| Custom SAST rule | Semgrep YAML + annotated tests | 2 findings, 2 true positives (SQL injection in login and search) |
| DAST | OWASP ZAP baseline and full scan (AJAX spider) | 528 URLs, 13 warnings; one true positive correlated with SAST, **one false negative** (SQL injection reported PASS), one out-of-scope false positive |
| SBOM / SCA | Syft (CycloneDX), Grype | 558 components, 160 vulnerabilities, ranked with CVSS, EPSS and KEV |
| Aggregation | Object-oriented Python, PostgreSQL | 236 findings from 4 tools normalised into one model → **12 P1**; idempotent imports, 8 tests |
| Reporting | Grafana (provisioned as code) | Open P1–P4, category × priority heatmap, SLA tracking, EPSS ranking, top CWE |
| CI/CD | GitHub Actions | Unit tests, Semgrep, Syft + Grype and ZAP baseline on every push ([workflow](.github/workflows/appsec.yml)) |

## Dashboard

![Grafana dashboard: open findings by priority, heatmap, SLA tracking](evidence/76_grafana_dashboard_overview.png)

## Findings

| ID | Title | CWE | OWASP | CVSS v4.0 | Found by |
| --- | --- | --- | --- | --- | --- |
| [F-003](findings/F-003-sqli-login-bypass.md) | SQL injection in login: bypass as administrator | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | A05:2025 Injection | **9.3 Critical** | Semgrep + manual (missed by SonarQube Community and ZAP) |
| [F-006](findings/F-006-poison-null-byte-backup.md) | Null byte bypasses the file-type filter: developer backup exposed | [CWE-158](https://cwe.mitre.org/data/definitions/158.html), [CWE-530](https://cwe.mitre.org/data/definitions/530.html) | A01:2025 | 6.9 Medium | Semgrep (directory listing) + manual |
| [F-002](findings/F-002-sensitive-data-in-jwt.md) | Password hash and TOTP secret in the JWT | [CWE-200](https://cwe.mitre.org/data/definitions/200.html), [CWE-916](https://cwe.mitre.org/data/definitions/916.html) | A04:2025 Cryptographic Failures | 6.3 Medium | Manual |
| [F-001](findings/F-001-idor-basket.md) | IDOR on shopping baskets | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | API1:2023 BOLA · A01:2025 | 5.3 Medium | Manual |
| [F-004](findings/F-004-open-redirect-allowlist-bypass.md) | Open redirect: allow-list bypassed by substring matching | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | A01:2025 | 5.3 Medium | Semgrep **and** ZAP |
| [F-005](findings/F-005-dom-xss-search.md) | DOM-based XSS in the product search | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | A05:2025 Injection | 5.1 Medium | ZAP hint + manual |

Each finding has a reproduction, evidence, root cause in the code, a fix example and references.

## Documentation

1. [Threat model](docs/01-threat-model.md): data-flow diagram, trust boundaries, STRIDE table
2. [SAST triage](docs/02-sast-triage.md): how to read a finding, verdicts, custom rule
3. [Semgrep vs SonarQube](docs/03-sast-comparison.md): what each tool found and missed
4. [DAST with ZAP](docs/04-dast-zap.md): baseline vs full scan, false negatives and false positives
5. [Aggregation and dashboard](docs/05-aggregation-and-dashboard.md): Python OOP, PostgreSQL, Grafana, results
6. [Injection exercises](docs/06-injection-exercises.md): UNION SQL injection, DOM XSS, poison null byte

## Repository layout

```text
docs/         method and analysis, one file per stage
findings/     one sheet per confirmed vulnerability
rules/        custom Semgrep rule and its test file
pipeline/     findings aggregator (Python), PostgreSQL schema, Grafana dashboard, Docker Compose
reports/      human-readable scan outputs (tables, HTML, logs)
evidence/     numbered screenshots referenced by the documents
targets/      where the code under test is cloned (not committed)
```

## Reproduce

Requirements: Docker Desktop, Git, PowerShell or a shell.

```powershell
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
git clone --depth 1 --branch v20.5.0 https://github.com/juice-shop/juice-shop.git targets/juice-shop
semgrep --test rules/                     # or through the semgrep/semgrep image, see docs/02
```

Each document lists the exact commands it used, with every option explained.

## What I took away

- A scanner gives candidates, not vulnerabilities. Value comes from triage and proof of exploitability.
- A green result is not a verdict: ZAP reported the login SQL injection as PASS.
- Severity is not priority: CVSS says how bad, EPSS how likely, KEV that it already happens; the product context decides.
- Tools overlap far less than expected, so correlation between SAST and DAST is the strongest signal.
- Every confirmed finding should become a rule or a regression test.

## Ethics

All testing ran on my own machine against intentionally vulnerable software. Active scans and exploitation were limited to the local lab. No real credentials are used or published.

## License

[MIT](LICENSE)
