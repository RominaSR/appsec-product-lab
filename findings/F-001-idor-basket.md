# F-001 · IDOR on shopping baskets (Broken Object Level Authorization)

| Field | Value |
| --- | --- |
| Component | REST API `GET /rest/basket/{id}` |
| Weakness | [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html) |
| OWASP | [API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) · [A01:2025 Broken Access Control](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/) |
| STRIDE | Information disclosure |
| CVSS v4.0 | 5.3 Medium · [`CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`](https://www.first.org/cvss/calculator/4.0#CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N) |
| CVSS v3.1 | 4.3 Medium · [`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N) |
| Status | **Confirmed by exploitation** |

## Observation
While browsing as a normal customer, the basket is loaded with its numeric ID in the URL (`/rest/basket/6`). IDs are sequential and predictable.

## Reproduction
```powershell
$t = "<JWT of customer account, UserId 26>"
curl.exe -s http://localhost:3000/rest/basket/6 -H "Authorization: Bearer $t"   # own basket: UserId 26
curl.exe -s http://localhost:3000/rest/basket/1 -H "Authorization: Bearer $t"   # someone else's basket
```
The second request returns basket 1, owned by **UserId 1** (the administrator account), with its products and quantities.

## Root cause
The server checks that the caller is **authenticated** (a valid token), but not that the basket **belongs** to the caller (authorization at object level).

## Fix
- Derive the basket from the identity in the token (`req.user.id`), never from a client-supplied ID, or
- check `basket.UserId === req.user.id` and return 403 otherwise;
- use non-guessable identifiers (UUID) as defence in depth, never as the only control;
- add an automated test: user A requesting user B's basket must get 403.

## Retest
To be replayed after the fix: the second request must return 403.

## Evidence
`evidence/22_curl_own_basket6.png` (own basket) · `evidence/23_idor_confirmed_basket1_userid1.png` (basket of UserId 1)

## Why the browser test returned 401
Typing `/rest/basket/1` in the address bar sends the `token` **cookie** but not the `Authorization` header. This API authenticates only through the header, which the application's JavaScript adds to its own requests. A valid test must reproduce the exact headers the application sends (curl, ZAP or Burp).
