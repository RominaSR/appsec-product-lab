# 01 · Threat model (STRIDE)

**Goal:** before scanning anything, decide what can go wrong in the application, where, and how badly. The scans then confirm or refute these hypotheses instead of producing an unprioritised list.

**Method:** draw a data-flow diagram (DFD), mark the trust boundaries, then ask the six STRIDE questions at each element and each flow that crosses a boundary.

## Data-flow diagram

```mermaid
flowchart LR
  subgraph Internet["Untrusted zone · Internet"]
    U([Customer / attacker<br/>browser])
    A([Administrator])
  end
  subgraph App["Application server · Node.js + Express"]
    FE[Angular single-page app<br/>static files]
    API[REST API<br/>/rest/* · /api/*]
    AUTH[Authentication<br/>JWT issuing and checks]
    UP[File upload<br/>and /ftp directory]
  end
  subgraph Data["Data zone"]
    DB[(SQLite database<br/>users · baskets · orders)]
    FS[(File system<br/>uploads · ftp)]
  end
  U -- "HTTP: login, search, basket<br/>JWT in header + cookie" --> API
  A -- "HTTP: administration" --> API
  U -- "HTTP: static files" --> FE
  API --> AUTH
  API -- "SQL queries" --> DB
  UP --> FS
  API --> UP
```

**Trust boundaries** (where data changes trust level, and where most attacks happen):

1. **Internet → application:** every request is attacker-controlled (URL, headers, payload).
2. **Application → database:** whatever reaches a query must have been validated or parameterised.
3. **Application → file system:** uploaded file names and contents are attacker-controlled.

## Observations from manual exploration

| # | Observation | Evidence |
| --- | --- | --- |
| O1 | Object IDs in URLs (`/rest/basket/6`, `/api/BasketItems/11`) | `evidence/06`, `08` |
| O2 | JWT sent in `Authorization` header **and** stored in `localStorage` and in a cookie without `HttpOnly`, `Secure`, `SameSite` | `evidence/11`, `15`, `18`, `21` |
| O3 | `Access-Control-Allow-Origin: *` on API responses | `evidence/12` |
| O4 | Plain HTTP: login payload carries the password unencrypted | `evidence/17` |
| O5 | Error page discloses the framework and version (`Express ^4.22.1`); custom header `X-Recruiting` | `evidence/19` |
| O6 | No `Content-Security-Policy` or `Strict-Transport-Security`; `X-Content-Type-Options` and `X-Frame-Options` present | `evidence/08` |
| O7 | JWT payload contains an MD5 password hash and the 2FA secret field | `evidence/24` |
| O8 | `/rest/admin/application-version` answers without authentication (`{"version":"20.5.0"}`): an *admin* route open to anyone | `evidence/25` |

## STRIDE analysis

| STRIDE | Threat | Where | Hypothesis / status | Planned verification |
| --- | --- | --- | --- | --- |
| **S** Spoofing | Session theft: token readable by JavaScript | Cookie and `localStorage` (O2) | Likely, if any XSS exists | Stage 3: find an XSS, then read the token |
| **S** Spoofing | Login bypass through injection in the login query | `POST /rest/user/login` | To test | Stage 2 (SAST: query built from input?) then stage 3 |
| **S** Spoofing | Forged JWT (weak signature checks, `alg` confusion) | Authentication | To test | Stage 2: review JWT verification code |
| **T** Tampering | Modify another user's basket items | `PUT /api/BasketItems/{id}` (O1) | To test | Stage 3: replay with another basket's item ID |
| **T** Tampering | Malicious file upload (type, size, path) | File upload (boundary 3) | To test | Stage 2 + stage 3 |
| **R** Repudiation | Actions not attributable: no security audit log | API | Likely | Stage 2: look for logging of logins and admin actions |
| **I** Information disclosure | Read another user's basket (IDOR / BOLA) | `GET /rest/basket/{id}` (O1) | **Confirmed · [F-001](../findings/F-001-idor-basket.md)** | Retest after fix |
| **I** Information disclosure | Password hash and 2FA secret in the token | JWT (O7) | **Confirmed · [F-002](../findings/F-002-sensitive-data-in-jwt.md)** | Retest after fix |
| **I** Information disclosure | Data readable from any origin | CORS `*` (O3) | Confirmed configuration, impact to assess | Stage 3 |
| **I** Information disclosure | Credentials sniffed on the network | Plain HTTP (O4) | Confirmed in the lab; production needs TLS and HSTS | Design recommendation |
| **I** Information disclosure | Technology fingerprinting from errors, headers and an unauthenticated admin route | Error pages, headers, `/rest/admin/*` (O5, O8) | Confirmed | Stage 3 (ZAP passive rules) |
| **I** Information disclosure | Files exposed in `/ftp` | File system (boundary 3) | To test | Stage 3 |
| **D** Denial of service | Expensive requests with no rate limiting (login, search) | API | To test | Stage 3 (careful, local only) |
| **E** Elevation of privilege | Customer reaches administrator functions (BFLA) | Admin routes | To test | Stage 2 (routes without role check) + stage 3 |
| **E** Elevation of privilege | Self-registration with `role: admin` in the payload (mass assignment) | `POST /api/Users` | To test | Stage 3: add `"role":"admin"` to the registration payload |

## How this model is used next

- **Stage 2 (SAST)** looks first at the code behind the "To test" rows: login query, JWT checks, upload handling, admin routes.
- **Stage 3 (DAST and manual testing)** tries to exploit them. Each confirmed row becomes a finding with CWE, OWASP category, CVSS score, evidence and fix.
- The model is updated as findings arrive: a threat model is a living document, not a one-off drawing.
