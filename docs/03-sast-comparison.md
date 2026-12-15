# 03 · Two SAST tools on the same code: Semgrep vs SonarQube

**Same scope for both:** Juice Shop v20.5.0 · `routes/`, `lib/`, `models/`, `server.ts` · 114 TypeScript files.

| | Semgrep (OSS, registry rules) | SonarQube Community Build |
| --- | --- | --- |
| Run | CLI in Docker | Scanner CLI in Docker → results in the web server |
| Rules applied | 80 (`p/owasp-top-ten`, `p/javascript`, `p/typescript`) | Quality profile *Sonar way* |
| Findings | 14 (all security) | 48 (14 security · 34 reliability · 14 maintainability) |
| Taint analysis (source → sink) | Yes, in open rules | **No** in Community Build: injection rules are in Developer Edition and above |
| Quality gate | None by itself (exit code in CI) | *Sonar way*: **Passed** |

## What each tool found (security)

| Weakness | File | Semgrep | SonarQube |
| --- | --- | :-: | :-: |
| **SQL injection, login** (confirmed, [F-003](../findings/F-003-sqli-login-bypass.md)) | `routes/login.ts:34` | ✅ | ❌ |
| SQL injection, search | `routes/search.ts:23` | ✅ | ❌ |
| Path traversal candidates (`res.sendFile`) ×4 | `fileServer`, `keyServer`, `logfileServer`, `quarantineServer` | ✅ | ❌ |
| Open redirect | `routes/redirect.ts:18` | ✅ | ❌ |
| Directory listing ×5 | `server.ts` | ✅ | ❌ |
| Hard-coded private key (JWT signing) | `lib/insecurity.ts` | ✅ (L54, where it is used) | ✅ Blocker (L21, where it is defined) |
| `eval` on user data | `routes/userProfile.ts:65` | ✅ | ✅ High |
| Compromised password in code | `lib/insecurity.ts:42` | ❌ | ✅ Blocker |
| Weak hash algorithm (MD5) | `lib/insecurity.ts:41` | ❌ | ✅ High · explains [F-002](../findings/F-002-sensitive-data-in-jwt.md) |
| Dynamic code execution ×4 | `lib/xml.ts`, `b2bOrder.ts`, `captcha.ts`, `fileUpload.ts` | ❌ | ✅ High |
| Weak pseudo-random generator | `lib/insecurity.ts:53` | ❌ | ✅ Medium |
| No request size limit (denial of service) | `server.ts:738` | ❌ | ✅ Medium |
| Plain HTTP | `lib/insecurity.ts` ×3 | ❌ | ✅ Low |
| Debug feature left enabled | `server.ts:720` | ❌ | ✅ Low |
| Regular expressions vulnerable to ReDoS ×9 (filed as *reliability*) | several | ❌ | ✅ Medium |

**Overlap: 2 weaknesses out of about 20.** Each tool sees what the other misses.

## Lessons

1. **No single SAST tool is enough.** Semgrep's open taint rules caught the injections, including the confirmed critical one; SonarQube Community Build cannot, by design of its edition. SonarQube caught secrets, weak cryptography and dynamic code execution that the Semgrep rulesets used here did not.
2. **A green quality gate is not a security verdict.** *Sonar way* applies its conditions to **new code**. On a first analysis everything is "overall code", so the gate passes with 2 Blocker issues. For a product release, add conditions on overall code (for example: 0 Blocker and 0 High security issues).
3. **Categories hide risk.** Nine ReDoS-prone regular expressions are filed under *reliability*; an attacker who can feed them input gets a denial of service. Triage reads the content, not only the label.
4. **Deduplicate before reporting.** The hard-coded key is reported at two different lines by the two tools: one weakness, two findings. The aggregation step (stage 6) merges them by file, CWE and location.
5. **Security Hotspots are deprecated** in this SonarQube version: findings that used to need manual review now appear directly as security issues.
