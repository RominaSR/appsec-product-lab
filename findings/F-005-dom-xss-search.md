# F-005 · DOM-based XSS in the product search

| Field | Value |
| --- | --- |
| Component | Front end · `frontend/src/app/search-result/search-result.component.ts:146` |
| Weakness | [CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)](https://cwe.mitre.org/data/definitions/79.html) |
| OWASP | [A05:2025 Injection](https://owasp.org/Top10/2025/) |
| STRIDE | Tampering, Elevation of privilege (script runs with the victim's session) |
| CVSS v4.0 | 5.1 Medium · [`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N`](https://www.first.org/cvss/calculator/4.0#CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N) |
| Detected by | ZAP passive rule *Dangerous JS Functions* (`bypassSecurityTrustHtml` in `main.js`) → confirmed manually |
| Status | **Confirmed by exploitation** |

## Reproduction

Type in the search box, or open the URL directly:

```text
http://localhost:3000/#/search?q=<iframe src="javascript:alert(`xss`)">
```

The browser executes the script: an alert box shows `xss` ([evidence/63](../evidence/63_dom_xss_alert_executed.png)).
Because the payload lives in the URL, an attacker only has to make a victim click a link.

## Root cause

```powershell
Select-String -Path targets\juice-shop\frontend\src\app\search-result\search-result.component.ts -Pattern "bypassSecurityTrust"
```

```ts
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)   // line 146
```

Angular escapes HTML by default. `bypassSecurityTrustHtml` explicitly **switches that protection off** for the search term, which is then inserted into the page as HTML ([evidence/64](../evidence/64_dom_xss_root_cause_bypassSecurityTrustHtml.png)).
Line 113 does the same for product descriptions (stored XSS path).

## Impact

Script runs in the victim's browser with their session: the `token` cookie has no `HttpOnly` flag and the JWT is also in `localStorage` (see [F-002](F-002-sensitive-data-in-jwt.md)), so it can be stolen and the account taken over.

## Fix

```ts
// Display the search term as text: Angular escapes it automatically.
this.searchValue = queryParam
// template: {{ searchValue }}   (not [innerHTML])
```

Defence in depth: a Content-Security-Policy without `unsafe-inline` (ZAP also reported CSP missing), `HttpOnly` on the session cookie, and a SAST rule that flags every `bypassSecurityTrust*` call for review.

## References

- [OWASP DOM-based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [Angular security guide: sanitization](https://angular.dev/best-practices/security)
