# F-004 · Open redirect: allow-list bypassed by substring matching

| Field | Value |
| --- | --- |
| Component | `GET /redirect?to=` · `routes/redirect.ts:18` |
| Weakness | [CWE-601: URL Redirection to Untrusted Site ('Open Redirect')](https://cwe.mitre.org/data/definitions/601.html) |
| OWASP | [A01:2025 Broken Access Control](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/) |
| STRIDE | Spoofing (phishing that starts on the trusted domain) |
| CVSS v4.0 | **5.3 Medium** · [`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N`](https://www.first.org/cvss/calculator/4.0#CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N) |
| CVSS v3.1 | 6.1 Medium · [`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N) |
| Detected by | SAST (Semgrep `express-open-redirect`, "needs review") **and** DAST (ZAP active rule 20019 *External Redirect*, High) |
| Status | **Confirmed by DAST** |

## Observation
Semgrep flagged `res.redirect(toUrl)` with a URL taken from the query string, but could not see that the route checks the URL against an allow-list first. Triage verdict: needs review.

ZAP's active scan then sent:

```
GET /redirect?to=https://4545330611552499799.owasp.org/?https://github.com/juice-shop/juice-shop
→ 302 Found, Location: https://4545330611552499799.owasp.org/...
```

The allowed URL `https://github.com/juice-shop/juice-shop` appears **inside** the attacker's URL, as a query string. The allow-list check only verifies that the allowed URL is **contained** in the value, so any domain can be reached.

## Impact
A link that starts with the shop's own trusted domain sends the victim to an attacker's site: phishing, fake login page, token theft.

## Fix
Parse the value and compare the **exact origin**, not a substring:

```ts
const allowed = new Set(['https://github.com', 'https://blockchain.info'])
const target = new URL(req.query.to as string)
if (!allowed.has(target.origin)) return res.status(406).send('Unrecognized target URL')
res.redirect(target.toString())
```

Better still, redirect to an **identifier** (`/redirect?to=github`) mapped server-side to a fixed URL.

## Why it matters for the method
The SAST tool saw the dangerous sink but not the weak check; the DAST tool proved the check could be bypassed. Correlating the two turned a "needs review" into a confirmed finding.

Evidence: `reports/zap-full.html` (alert *External Redirect*, parameter `to`), `evidence/60_zap_full_warnings.png`.
