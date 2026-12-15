# F-002 · Password hash and account data exposed in the JWT

| Field | Value |
| --- | --- |
| Component | Authentication · JWT issued by `POST /rest/user/login` |
| Weakness | [CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html) · [CWE-916: Use of Password Hash With Insufficient Computational Effort](https://cwe.mitre.org/data/definitions/916.html) |
| OWASP | [A04:2025 Cryptographic Failures](https://owasp.org/Top10/2025/) · [API3:2023 Broken Object Property Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/) |
| STRIDE | Information disclosure |
| CVSS v4.0 | 6.3 Medium · [`CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`](https://www.first.org/cvss/calculator/4.0#CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N) · AT:P because the attacker must first obtain a token (XSS, logs, shared device) |
| Status | **Confirmed** |

## Observation
A JWT payload is only Base64-encoded, not encrypted: anyone holding the token can read it. Decoding the token of a test account (locally, never on a third-party website) shows:

```json
{"data":{"id":26,"email":"romina@lab.test","password":"379b6051…","role":"customer",
 "deluxeToken":"","lastLoginIp":"0.0.0.0","totpSecret":"", ...},"bid":6,"iat":1797327516}
```

- `password`: 32 hexadecimal characters, the format of an **MD5** hash: fast, unsalted, crackable offline in seconds for common passwords.
- `totpSecret`: the two-factor authentication secret would travel in the token for users who enable 2FA.
- `role`: harmless to read, but shows the authorization model relies on a claim the client carries.

## Reproduction
```powershell
$p = $t.Split('.')[1].Replace('-','+').Replace('_','/')
while ($p.Length % 4) { $p += '=' }
[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p))
```

## Chaining
The same token is stored in `localStorage` and in a cookie without `HttpOnly`, `Secure` or `SameSite`. One XSS is enough to steal it, and with it the password hash and the 2FA secret.

## Fix
- Put only the minimum in the token: a user ID and a role, never a password hash or a secret.
- Store passwords with a slow, salted algorithm (Argon2id or bcrypt).
- Set the session cookie with `HttpOnly; Secure; SameSite=Strict`, and avoid `localStorage` for tokens.

## Evidence
`evidence/24_jwt_payload_contains_md5_password_hash.png`
