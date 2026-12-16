# 06 · Injection exercises: from scanner hint to proof

Three short exercises on the running Juice Shop, each starting from a scanner hint and ending with a proof or a clear open question.

| # | Technique | Hint from | Result | Finding |
| --- | --- | --- | --- | --- |
| A1 | SQL injection with `UNION` in the product search | Semgrep (`routes/search.ts:23`) and the custom rule | **Injection confirmed, extraction not yet completed**: SQLite returned *"SELECTs to the left and right of UNION do not have the same number of result columns"* | Same root cause as [F-003](../findings/F-003-sqli-login-bypass.md) |
| A2 | DOM-based XSS in the search box | ZAP passive rule *Dangerous JS Functions* | Script executed | [F-005](../findings/F-005-dom-xss-search.md) |
| A3 | Poison null byte on `/ftp` | Semgrep directory listing finding | Backup file downloaded | [F-006](../findings/F-006-poison-null-byte-backup.md) |

## A1 · What the error tells us

```text
http://localhost:3000/rest/products/search?q=qwert'))%20UNION%20SELECT%20id,email,password,'4','5','6','7','8','9'%20FROM%20Users--
```

The 500 error ([evidence/61](../evidence/61_sqli_union_column_count_error.png)) is itself informative:

1. **Our SQL reached the database.** Only an injected `UNION` can trigger that message: the injection is confirmed.
2. **The database is SQLite** and the error is returned to the client: an information disclosure ([CWE-209](https://cwe.mitre.org/data/definitions/209.html)) that helps attackers.
3. **The product query has a different number of columns than 9** in this version. The standard next step is to enumerate it: add `,'10'`, then `,'11'`… until the error disappears.

The fix is the same as F-003: bind parameters (`replacements: { q: '%' + criteria + '%' }`), and a generic error message to the client.

## A2 · DOM XSS

Payload `<iframe src="javascript:alert(`xss`)">` in the search box ([evidence/62](../evidence/62_dom_xss_payload_in_search.png), [63](../evidence/63_dom_xss_alert_executed.png)). Root cause found with one search in the source ([evidence/64](../evidence/64_dom_xss_root_cause_bypassSecurityTrustHtml.png)): `bypassSecurityTrustHtml` switches off Angular's built-in escaping.

## A3 · Poison null byte

`/ftp/package.json.bak%2500.md` bypasses the `.md`/`.pdf` filter ([evidence/66](../evidence/66_poison_null_byte_backup_download.png)). Juice Shop's own challenge tracker confirmed both A2 and A3 ([evidence/65](../evidence/65_challenges_solved_dom_xss_null_byte.png)).

## Lesson

Each scanner hint needed a human step to become a finding: a payload, a source-code search, or reading an error message carefully. A "500 error" is not a failure of the test; it is evidence.
