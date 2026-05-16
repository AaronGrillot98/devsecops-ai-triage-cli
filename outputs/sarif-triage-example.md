# SARIF Triage Report

## Executive Summary

- **Tool:** SecurityScanner v1.0.0
- **Total findings:** 8
- **Severity breakdown:** error: 2, warning: 3, note: 2, none: 1
- **Files affected:** 5
- **Highest-risk rule:** SEC001 (SQL injection via string concatenation)

## Highest-Priority Findings

| # | Rule | Severity | File | Line | CWE |
|---|------|----------|------|------|-----|
| 1 | SEC001 | error | src/auth/login.py | 42 | CWE-89 |
| 2 | SEC002 | error | src/api/handlers.js | 88 | CWE-79 |
| 3 | SEC003 | warning | src/api/handlers.js | 145 | CWE-22 |
| 4 | SEC004 | warning | src/auth/login.py | 110 | - |
| 5 | SEC003 | warning | src/utils/files.py | 30 | CWE-22 |

## Business / Security Impact

- **#1 SEC001 (SQL injection, login.py:42):** User-supplied input is concatenated
  into a SQL query in the authentication path. A successful exploit could allow
  authentication bypass and full database read access. This is the single
  highest-impact finding.
- **#2 SEC002 (XSS, handlers.js:88):** Response data is inserted into the DOM
  without escaping. Risk is account takeover via session-cookie theft.
- **#3 SEC003 (path traversal, handlers.js:145):** A `../` payload in the
  filename parameter could allow arbitrary file read from the web root.
- **#4 SEC004 (weak crypto):** MD5 is being used for password verification —
  low immediate exploit risk for an attacker who only sees hashes, but a
  compliance and defense-in-depth gap.

## False-Positive Likelihood

| # | Rule | FP likelihood | Reasoning |
|---|------|---------------|-----------|
| 1 | SEC001 | Low | The taint flow is direct from `request.form` to the query string. |
| 2 | SEC002 | Low | The sink is `innerHTML` with no sanitizer in between. |
| 3 | SEC003 | Medium | A path-normalization helper exists nearby — verify it is invoked. |
| 4 | SEC004 | Low | The MD5 call is unambiguous and used for credential hashing. |
| 5 | SEC003 | Medium | Same rule, different file — verify normalization. |

## Prioritized Remediation Order

1. **SEC001 / login.py:42** — Replace string concatenation with parameterized
   queries (psycopg `execute(sql, params)` or SQLAlchemy bound parameters).
2. **SEC002 / handlers.js:88** — Switch from `innerHTML` to `textContent` or
   use a vetted sanitizer (DOMPurify) when HTML is required.
3. **SEC003 / handlers.js:145 + files.py:30** — Normalize and validate the
   filename against an allow-list of directories before opening.
4. **SEC004 / login.py:110** — Migrate password verification to Argon2id or
   bcrypt with a rolling rehash on next successful login.
5. Address the remaining `warning` and `note` findings in the next sprint.

## Developer-Friendly Explanation

- **SQL injection:** Treat user input as data, not code. The fix is one line in
  most cases — use a parameterized query.
- **XSS via innerHTML:** The browser will execute any `<script>` you put into
  the DOM. Insert text as text.
- **Path traversal:** `../` segments are how an attacker escapes your intended
  directory. Always resolve and check the final path.
- **Weak hashing:** MD5 is fast on purpose — that is bad for password hashing.

## Assumptions and Limitations

- Severity classification is based on the SARIF `level` field and CWE tags
  present in the file. Verify against your organization's risk model.
- False-positive estimates are heuristic. Confirm by reading each finding's
  surrounding code before closing.
- This is AI-assisted triage. The source-of-truth is the scanner output and a
  human review.
