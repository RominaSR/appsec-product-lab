# 04 · DAST with OWASP ZAP

**Target:** the running Juice Shop container, reached as `http://juice-shop:3000` on the private Docker network `appsec-net`.
**Tool:** ZAP 2.17.1, official image `ghcr.io/zaproxy/zaproxy:stable` (GitHub Container Registry), headless.

## Scan 1 · Baseline (passive, unauthenticated)

```powershell
docker network connect appsec-net juice-shop
docker run --rm -t --network appsec-net -v "${PWD}/reports:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://juice-shop:3000 -r zap-baseline.html -J zap-baseline.json -I
```

A baseline scan crawls the site for about a minute and **only observes** the responses: no attack payload is sent. Safe even in production.

**Result:** 116 URLs crawled · 62 checks passed · 6 warnings · 0 High.

| Alert | Risk | CWE | What it means here |
| --- | --- | --- | --- |
| Content Security Policy (CSP) header not set | Medium | [693](https://cwe.mitre.org/data/definitions/693.html) | No browser-side limit on which scripts may run: any XSS has full effect |
| Cross-Domain Misconfiguration (`Access-Control-Allow-Origin: *`) | Medium | [264](https://cwe.mitre.org/data/definitions/264.html) | Confirms observation O3 of the threat model |
| Cross-Origin-Embedder-Policy / Opener-Policy missing | Low | 693 | Isolation headers absent |
| Dangerous JS Functions: `bypassSecurityTrustHtml(` in `main.js` | Low | [749](https://cwe.mitre.org/data/definitions/749.html) | The Angular front end **switches off its own HTML sanitizer** somewhere: a DOM XSS candidate, to test manually |
| Modern Web Application | Info | — | Single-page application: the classic spider finds few links; use the AJAX (browser-based) spider |
| Storable / cacheable content | Info | 524 | Static files, low impact |

## What the baseline missed, and why

| Known weakness | Baseline verdict | Reason |
| --- | --- | --- |
| Token cookie without `HttpOnly`, `Secure`, `SameSite` (O2) | PASS | The scan was **unauthenticated**: the `token` cookie only exists after login |
| SQL injection in the login ([F-003](../findings/F-003-sqli-login-bypass.md)) | not tested | Passive scan: no payload sent |
| IDOR on baskets ([F-001](../findings/F-001-idor-basket.md)) | not tested | Authorization logic is invisible to a scanner that does not know who owns what |
| Directory listing on `/ftp` (Semgrep) | PASS on rule 10033 | The rule recognises classic Apache/IIS listing pages; the crawler did reach `/ftp` and its files |
| Stack trace paths (`node_modules/express/lib/router/index.js:376:14`) | not flagged | The crawler followed links taken from an error page that discloses internal paths: an information disclosure the rule set did not report |

**Lesson:** a green passive scan says little. Coverage depends on authentication, on how the application is crawled, and on what kind of scan runs.

## Scan 2 · Full scan (spider + AJAX spider + active attacks, unauthenticated)

```powershell
docker run --rm -t --network appsec-net -v "${PWD}/reports:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py -t http://juice-shop:3000 -j -m 3 -r zap-full.html -J zap-full.json -I
```

- `zap-full-scan.py`: crawls, then **sends attack payloads** (SQL injection, XSS, path traversal…). Only against a target you own.
- `-j`: adds the AJAX spider, which drives a real headless browser so the single-page application's routes are discovered.
- `-m 3`: spider for at most 3 minutes.
- `-I`: do not fail the run on warnings (we read the report instead).
- Active rules print nothing until they finish; add `-d` (debug) to watch progress.

**Result:** 528 URLs · 130 checks passed · 13 warnings · 0 failures.

| Alert | Risk | CWE | Triage |
| --- | --- | --- | --- |
| External Redirect (rule 20019) | High | [601](https://cwe.mitre.org/data/definitions/601.html) | **True positive**, also flagged by Semgrep → [F-004](../findings/F-004-open-redirect-allowlist-bypass.md) |
| Off-site Redirect | High | 601 | Same root cause as F-004 |
| Application Error Disclosure + Private IP Disclosure | Medium / Low | [209](https://cwe.mitre.org/data/definitions/209.html) | `POST /rest/user/reset-password` returns HTTP 500 with internal details: true positive, low impact |
| Session ID in URL Rewrite | Medium | [598](https://cwe.mitre.org/data/definitions/598.html) | socket.io puts its session ID (`sid`) in the URL: transport ID, not the login token. Low risk, documented |
| CSP, anti-clickjacking, X-Content-Type-Options, Permissions-Policy, COEP | Medium / Low | 693, 1021 | Missing hardening headers: one fix in the Express middleware (`helmet`) |
| Cross-Domain Misconfiguration (`*`) | Medium | 264 | Same as baseline (O3) |
| Cookie without HttpOnly | Low | [1004](https://cwe.mitre.org/data/definitions/1004.html) | **False positive / out of scope**: the cookie is GitHub's `_octo`, reached by following a redirect to github.com |
| Timestamp disclosure, Dangerous JS functions | Info / Low | — | Informational; the `bypassSecurityTrustHtml` call is the DOM XSS sink |

### What the full scan got wrong

| Weakness | Full-scan verdict | Ground truth | Why |
| --- | --- | --- | --- |
| SQL injection in `POST /rest/user/login` | **PASS** | Exploited manually, CVSS 9.3 ([F-003](../findings/F-003-sqli-login-bypass.md)) | **False negative.** The login takes a JSON body sent by JavaScript; the scan had no authenticated context and no API definition, so the payloads never reached the vulnerable parameter in a useful way |
| IDOR on baskets | not reported | Confirmed ([F-001](../findings/F-001-idor-basket.md)) | Needs two users and knowledge of ownership |
| `/rest/admin/application-configuration` readable without login | not reported | Observed manually | Unauthenticated admin data is a business-logic issue |

**Lessons**

1. A PASS is "not found by this scan", never "not vulnerable".
2. DAST on APIs needs authentication and the API contract (OpenAPI) to be useful.
3. Scope control matters: exclude third-party hosts (`-z` / context) or triage will chase other people's cookies.
4. The strongest signal comes from correlation: F-004 was found by **both** SAST and DAST.
