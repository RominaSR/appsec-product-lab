# F-003 · SQL injection in the login: authentication bypass as administrator

| Field | Value |
| --- | --- |
| Component | `POST /rest/user/login` · `routes/login.ts:34` |
| Weakness | [CWE-89: Improper Neutralization of Special Elements used in an SQL Command](https://cwe.mitre.org/data/definitions/89.html) |
| OWASP | [A05:2025 Injection](https://owasp.org/Top10/2025/) · [A07:2025 Authentication Failures](https://owasp.org/Top10/2025/) |
| STRIDE | Spoofing · Elevation of privilege |
| CVSS v4.0 | **9.3 Critical** · [`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`](https://www.first.org/cvss/calculator/4.0#CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N) |
| CVSS v3.1 | 9.1 Critical · [`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N) |
| Detected by | SAST · Semgrep rule `javascript.sequelize.security.audit.sequelize-injection-express` |
| Status | **Confirmed by exploitation** |

## Vulnerable code
```ts
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`,
  { model: UserModel, plain: true })
```
The email typed by the user is pasted **inside** the SQL text. The database cannot tell data from code.

## Reproduction
1. Open the login page, no account needed.
2. Email: `' OR 1=1--` · Password: any value (`x`).
3. The query becomes
   `SELECT * FROM Users WHERE email = '' OR 1=1--' AND password = '…' AND deletedAt IS NULL`
   - `'` closes the email string early;
   - `OR 1=1` makes the condition always true;
   - `--` comments out the rest, including the password check.
4. The database returns every user; the application logs in as the first one: **`admin@juice-sh.op`**.

Evidence: `evidence/32_sqli_login_payload_typed.png`, `33_sqli_logged_in_as_admin.png`, `34_sqli_login_request_payload.png`, `35_sqli_login_response_admin_token_bid1.png` (server answer: a valid JWT for `admin@juice-sh.op`, basket `bid: 1`).

## Impact
Anyone on the network becomes administrator without a password: full read and write access to users, orders and the administration pages.

## Fix
**Never build SQL by concatenating input. Pass the values separately from the query text.**

Option 1 · parameterized query (bind parameters, a true prepared statement):
```ts
models.sequelize.query(
  'SELECT * FROM Users WHERE email = $email AND password = $password AND deletedAt IS NULL',
  {
    bind: { email: req.body.email || '', password: security.hash(req.body.password || '') },
    model: UserModel, plain: true
  })
```
The query text is sent to the database **once, with placeholders**; the values travel separately and are always treated as data. `' OR 1=1--` is then searched for literally as an email address and finds nothing.

Option 2 · let the ORM build the query (preferred):
```ts
UserModel.findOne({
  where: { email: req.body.email, password: security.hash(req.body.password), deletedAt: null }
})
```
Sequelize generates a parameterized query itself.

Defence in depth (does not replace the fix):
- store passwords with Argon2id or bcrypt, and compare in code rather than inside the SQL `WHERE`;
- rate-limit the login and alert on repeated failures;
- run the database account with the least privileges needed.

## Retest
Replay the payload after the fix: the login must fail with 401, and a normal login must still work.
