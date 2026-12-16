# F-006 · File-type filter bypassed with a poison null byte: developer backup exposed

| Field | Value |
| --- | --- |
| Component | `GET /ftp/{file}` (static file listing and download) |
| Weakness | [CWE-158: Improper Neutralization of Null Byte or NUL Character](https://cwe.mitre.org/data/definitions/158.html) · [CWE-530: Exposure of Backup File to an Unauthorized Control Sphere](https://cwe.mitre.org/data/definitions/530.html) |
| OWASP | [A01:2025 Broken Access Control](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/) |
| CVSS v4.0 | 6.9 Medium · [`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`](https://www.first.org/cvss/calculator/4.0#CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N) |
| Detected by | Semgrep (directory listing on `/ftp`, `server.ts`) → exploited manually |
| Status | **Confirmed by exploitation** |

## Reproduction

`/ftp` is browsable and lists `package.json.bak`, but the server only serves `.md` and `.pdf` files. Requesting:

```text
http://localhost:3000/ftp/package.json.bak%2500.md
```

downloads the backup ([evidence/66](../evidence/66_poison_null_byte_backup_download.png)).

- `%25` is an encoded `%`, so `%2500` becomes `%00` after the first decoding.
- `%00` is the null byte, the end-of-string marker in C and in many libraries.
- The extension check sees `.md` and accepts; the file lookup stops at the null byte and opens `package.json.bak`.

## Impact

A developer backup of `package.json` reveals the exact dependency versions, which makes the SCA results directly exploitable by an attacker. The same technique would expose any other file in the folder.

## Fix

- Decode the path **once**, reject any `%00` / control character, then check the extension against an allow-list.
- Better: serve only files listed in an explicit allow-list, never a raw directory.
- Remove backups from anything that is served; disable directory listing (`serveIndex`).

## Why it matters for firmware

The null byte is a C string terminator. Embedded web interfaces written in C are classic victims of this bug class.
