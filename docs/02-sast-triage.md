# 02 · SAST with Semgrep: results and triage

**Scope of the first scan:** `routes/` (server-side request handlers), Juice Shop **v20.5.0**, the version running in the container.
**Rules:** registry ruleset `p/owasp-top-ten` · 76 rules applied · 63 files · 100 % of lines parsed · 24 s.
**Result:** 8 findings (3 ERROR, 5 WARNING). Raw output: `reports/semgrep-routes-owasp-debug.log`.

## How to read a finding
- **Rule ID** `javascript.sequelize.security.audit.sequelize-injection-express` = language · framework · category · type · rule. `audit` means a broad rule meant for manual review: more false positives.
- **Severity** `❯❯❱` ERROR, `❯❱` WARNING.
- **Taint logic:** a **source** the attacker controls (`req.body`, `req.query`, `req.params`) reaches a **sink** that is dangerous with untrusted data (`sequelize.query`, `eval`, `res.sendFile`, `res.redirect`) without an effective **sanitizer** in between. Semgrep does not always see sanitizers: that is the triage work.

## Triage questions
1. Is the input really attacker-controlled?
2. Does it reach the sink without effective validation?
3. Is the route reachable (authentication, role)?
4. What is the impact?
5. Can I prove it?

Outcome: **TP confirmed** · **TP mitigated** · **False positive** · **Needs review**.

## Findings

| # | Location | Source → sink | Verdict | Vulnerable pattern → safe pattern |
| --- | --- | --- | --- | --- |
| 1 | `routes/login.ts:34` | `req.body.email` → `sequelize.query` | **TP confirmed · [F-003](../findings/F-003-sqli-login-bypass.md)** (admin login without password) | ``query(`… email = '${req.body.email}' …`)`` → `query('… email = $email …', { bind: { email } })` or `UserModel.findOne({ where: { email } })` |
| 2 | `routes/search.ts:23` | `criteria` (search box) → `sequelize.query` | Probable TP · to exploit in stage 3 | ``query(`… LIKE '%${criteria}%' …`)`` → `query('… LIKE :q …', { replacements: { q: '%' + criteria + '%' } })` |
| 3 | `routes/userProfile.ts:65` | username → `eval` | Needs review · potential RCE | `eval(code)` → never evaluate input; parse with a fixed template or a safe expression library |
| 4 | `routes/redirect.ts:18` | `query.to` → `res.redirect` | Needs review · allow-list not seen by Semgrep | substring check (`url.includes(allowed)`) → parse with `new URL()` and compare the **exact** origin with an allow-list |
| 5 | `routes/fileServer.ts:32` | file name → `res.sendFile` | Needs review · `audit` rule | `path.resolve('ftp/', file)` → allow-list of names or `path.basename(file)`, then check the resolved path starts with the intended folder |
| 6 | `routes/keyServer.ts:14` | file name → `res.sendFile` | Needs review | same as 5 |
| 7 | `routes/logfileServer.ts:14` | file name → `res.sendFile` | Needs review | same as 5 |
| 8 | `routes/quarantineServer.ts:14` | file name → `res.sendFile` | Needs review | same as 5 |

## Why a parameterized query fixes SQL injection
With concatenation, the database receives **one string** in which data and code are mixed, so a quote in the data can end the string and start new SQL. With a parameterized query (prepared statement), the database receives the **query text with placeholders first**, compiles it, then receives the **values separately**. A value can never become code, whatever characters it contains.

## Full server-side scan
**Scope:** `routes/`, `lib/`, `models/`, `server.ts` · rulesets `p/owasp-top-ten`, `p/javascript`, `p/typescript` · 80 rules applied · 114 files · 100 % parsed · option `--no-git-ignore` (file listing through Git was the bottleneck on the Windows bind mount).
**Result:** 14 findings: the 8 above, plus:

| # | Location | Rule | Verdict | Vulnerable pattern → safe pattern |
| --- | --- | --- | --- | --- |
| 9 | `lib/insecurity.ts:54` | `jwt-hardcode.hardcoded-jwt-secret`: the JWT signing key is in the source code | Needs review · potentially critical: whoever reads the key can forge an administrator token | key in a constant → key loaded at start-up from a secret manager or an HSM, never committed; rotate after exposure |
| 10–14 | `server.ts:271, 292, 296, 300, 304` | `express-check-directory-listing`: `serveIndex` on `/infrastructure`, `/ftp`, `/.well-known`, `/encryptionkeys`, `/support/logs` | Probable TP · to verify by browsing (stage 3) | `serveIndex(...)` on sensitive folders → no directory listing; serve only named files, behind authentication |

Evidence: `evidence/37`, `38`, `39`.

## Ground truth
Juice Shop marks its intentional flaws in the code (`// vuln-code-snippet vuln-line <challenge>`). Findings 1 and 2 carry this marker. Precision and coverage of Semgrep will be measured against these markers once the full scan is done.

## Custom rule tuned to the stack
Registry rules are generic. A custom rule targets the exact pattern behind the confirmed SQL injection ([F-003](../findings/F-003-sqli-login-bypass.md)): a Sequelize raw query written as a template literal that contains `${...}`.

- Rule: [`rules/sequelize-raw-query-interpolation.yaml`](../rules/sequelize-raw-query-interpolation.yaml) · pattern `` $DB.query(`...${$X}...`, ...) `` · CWE-89 · A05:2025.
- Test file: [`rules/sequelize-raw-query-interpolation.ts`](../rules/sequelize-raw-query-interpolation.ts) · 2 vulnerable cases (`ruleid`) must be flagged, 3 safe cases (`ok`: bind parameters, ORM, constant query) must not. `semgrep --test rules/` → **All tests passed**.
- Result on the server code (114 files): **2 findings, 2 true positives** (`login.ts:34`, `search.ts:23`): precision 100 % on this code, against 14 findings for the 80 registry rules.

Evidence: `evidence/53_custom_rule_tests_passed.png`, `evidence/54_custom_rule_2_findings_precision_100.png`.
