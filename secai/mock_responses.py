"""Deterministic mock responses for --mock mode.

These responses let the project be demoed in CI or on machines without an
ANTHROPIC_API_KEY. They are hand-written to match the output format that
each prompt asks Claude to produce.
"""

from __future__ import annotations

SARIF_MOCK = """## Executive Summary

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
  human review."""

TERRAFORM_MOCK = """## Security Review Summary

- **Files reviewed:** 1
- **Resources detected:** 7
- **Risk findings:** 6 (1 critical, 3 high, 2 medium)
- **Headline risk:** A public-readable S3 bucket with no encryption.

## Risky Resources

| # | Resource | Category | Severity | Line |
|---|----------|----------|----------|------|
| 1 | aws_s3_bucket.public_assets | public_exposure | critical | 14 |
| 2 | aws_security_group.web_sg | public_exposure | high | 38 |
| 3 | aws_iam_policy.admin_all | iam | high | 58 |
| 4 | aws_s3_bucket.public_assets | encryption | high | 14 |
| 5 | aws_db_instance.app_db | encryption | medium | 74 |
| 6 | (module-wide) | logging | medium | - |

## Public Exposure Concerns

- **aws_s3_bucket.public_assets (line 14):** `acl = "public-read"` exposes
  every object in this bucket to the open internet. Even if the current
  objects are non-sensitive, future uploads inherit the exposure.
- **aws_security_group.web_sg (line 38):** Ingress `0.0.0.0/0` on port 22
  exposes SSH globally. SSH should be reached through a bastion, SSM Session
  Manager, or at minimum a VPN CIDR.

## IAM Concerns

- **aws_iam_policy.admin_all (line 58):** `"Action": "*"` and `"Resource": "*"`
  is an unbounded grant. Even if the policy is attached only to an admin
  group, a credential compromise becomes a full-account compromise. Replace
  with the smallest set of `Action` verbs the role actually needs.

## Logging / Monitoring Gaps

- No `aws_cloudtrail` resource is declared in this configuration. Without
  CloudTrail you have no audit history of API calls — making incident
  response after a breach difficult or impossible.
- No `aws_config_configuration_recorder`. AWS Config is the standard control
  for tracking configuration drift on regulated resources.

## Encryption / Storage Concerns

- **aws_s3_bucket.public_assets:** No `server_side_encryption_configuration`
  block. SSE-S3 is one resource block and has no operational cost.
- **aws_db_instance.app_db:** `storage_encrypted` is not set. Enable it on
  the next replacement window (changing this on an existing instance
  triggers a replacement).

## Least-Privilege Suggestions

1. Replace `Action: "*"` with the specific verbs admins use (CloudShell,
   IAM read, billing read, etc.).
2. Scope `Resource: "*"` to the specific ARNs the role manages.
3. Move SSH access behind SSM Session Manager and remove the 22/tcp rule.
4. Replace `public-read` with a CloudFront distribution and an origin
   access identity for the bucket.

## Remediation Checklist

- [ ] Remove `acl = "public-read"` from `aws_s3_bucket.public_assets`.
- [ ] Add `server_side_encryption_configuration` to all S3 buckets.
- [ ] Restrict `web_sg` ingress to the bastion or VPN CIDR.
- [ ] Replace wildcard IAM policy with a scoped policy.
- [ ] Set `storage_encrypted = true` on the RDS instance.
- [ ] Add `aws_cloudtrail` and `aws_config_configuration_recorder`.

## Assumptions and Limitations

This is a lightweight AI-assisted review of HCL text. It does not replace
[Checkov](https://www.checkov.io/), [tfsec](https://aquasecurity.github.io/tfsec/),
or `terraform validate`. Run those tools in CI for authoritative results.
"""

SECRET_MOCK = """## Triage Summary

- **Total findings:** 6
- **Unique secrets:** 5 (1 duplicate group)
- **By urgency:** critical: 2, high: 2, medium: 1, low: 1

## Findings by Urgency

| # | Tier | Type | File | Line | Redacted |
|---|------|------|------|------|----------|
| 1 | critical | AWS Access Key | src/config/prod.py | 12 | AKIA***E001 |
| 2 | critical | Private Key | infra/keys/server.pem | 1 | -----***KEY- |
| 3 | high | GitHub PAT | scripts/deploy.sh | 8 | ghp_***abcd |
| 4 | high | Slack Token | src/notify/slack.py | 22 | xoxb***FAKE |
| 5 | medium | Generic API Key | tests/fixtures/keys.json | 5 | test***1234 |
| 6 | low | Entropy Match | vendor/lib.min.js | 1 | abcd***wxyz |

## Rotation Priority and Recommended Action

1. **AWS Access Key (critical, src/config/prod.py:12)** — Rotate now. Run
   `aws iam delete-access-key`, then mint a new key and store it in your
   secrets manager. Audit CloudTrail for any use of the leaked key.
2. **Private Key (critical, infra/keys/server.pem)** — Treat the host as
   compromised. Generate a new key pair, replace the public key on every
   host that trusts it, and revoke the old one.
3. **GitHub PAT (high, scripts/deploy.sh:8)** — Revoke at
   https://github.com/settings/tokens. Replace with a GitHub App token or
   short-lived OIDC credential.
4. **Slack Token (high, src/notify/slack.py:22)** — Rotate the bot token in
   the Slack admin console. Move the new token to environment variables.
5. **Generic API Key (medium, tests/fixtures/keys.json:5)** — Looks like a
   test fixture; confirm it has never been usable in production. Replace
   with an obvious dummy string like `EXAMPLE_KEY_DO_NOT_USE`.
6. **Entropy Match (low, vendor/lib.min.js)** — Almost certainly a false
   positive in minified vendor code. Add a `.gitleaksignore` entry after
   confirming.

## Exposure Risk Assessment

- The AWS key, GitHub PAT, and Slack token are in source files that look
  production-bound (paths under `src/` and `scripts/`). Assume they have
  been pulled by every clone of the repository.
- The private key sits under `infra/keys/`. If the repository has ever been
  public or shared, the host must be rebuilt — rotating the key alone is
  not sufficient.
- Test-fixture matches are lower-risk but should still be cleaned up so
  future automated scans stay quiet.

## Developer-Safe Explanation

A leaked credential is a credential the attacker already has. Rotation
removes the attacker's access. **Removing the secret from the latest
commit does not remove it from history** — Git keeps every version of
every file. After rotation, treat the old secret as permanently public.

## Suggested Ticket Text

> **Title:** Rotate leaked AWS access key (AKIA***E001)
>
> **Summary:** Gitleaks flagged an AWS access key in `src/config/prod.py:12`
> (commit `abc123de`, author `dev@example.com`). The key has been redacted
> in the scan report. Rotate the key in IAM, audit CloudTrail for usage,
> and update the deployment to read credentials from the secrets manager.
>
> **Acceptance:** old key deleted; new key in secrets manager; CloudTrail
> audit attached; commit removing the secret merged.

## Assumptions and Limitations

- Urgency tiers are heuristic based on prefix and file path. Confirm
  against your secret-handling policy before closing any ticket.
- This tool never displays full secret values. Redaction happens at parse
  time, before any data reaches the prompt or the report.
"""

CVE_MOCK_WITH_CONTEXT = """## CVE-2024-3094 Summary

**Plain-English summary**

A backdoor was discovered in versions 5.6.0 and 5.6.1 of the xz-utils
compression library. The backdoor was introduced by a long-trusted
maintainer who had spent years building credibility on the project. It
was triggered during the SSH daemon's startup on systems where liblzma
was linked into sshd, and it allowed remote unauthenticated code
execution to a holder of a specific cryptographic key.

**Affected component**

xz-utils / liblzma 5.6.0 and 5.6.1. Distributions that link sshd against
liblzma (notably via systemd's libsystemd dependency on liblzma) were
exploitable.

**Severity explanation**

CVSS 10.0. Pre-authentication remote code execution as root on Internet-
facing SSH — the highest-impact class of vulnerability. The blast radius
was narrowed only by the short window before discovery.

**Exploitability context**

Real, working exploitation required a private key held by the attacker.
Public reproduction was not possible at the time of disclosure. However,
the backdoor was present in pre-release distribution channels (Debian
unstable, Fedora Rawhide, openSUSE Tumbleweed, Kali rolling).

**Recommended action**

Downgrade to 5.4.x or upgrade to a patched 5.6.x release. Inventory hosts
that ran the affected versions even briefly. Rotate any SSH host keys
that were live on those hosts. Audit authentication logs for unusual
sshd activity in the affected window.

**Detection ideas**

- Inventory liblzma versions across the fleet (`xz --version`).
- Hash-check liblzma binaries against known-good builds.
- Look for sshd processes with unusual CPU on startup (the backdoor
  added measurable initialization overhead).
- Network: alert on SSH banner mismatches or unexpected sshd
  cipher-suite advertisements.

**Patch / mitigation guidance**

Pin distribution package versions to known-good. Restore from a clean
package mirror. Treat any host that ran 5.6.0/5.6.1 as potentially
compromised until proven otherwise.

## Assumptions and Limitations

This summary draws on the optional context file you supplied. Verify
against the official NVD entry and your distribution's security advisory
before taking remediation action.
"""

CVE_MOCK_NO_CONTEXT = """## CVE-2024-3094 Summary

**Plain-English summary**

CVE-2024-3094 is the identifier for a high-impact supply-chain backdoor
in the xz-utils compression library, disclosed in March 2024. The
backdoor allowed remote code execution on systems where SSH was linked
against the affected liblzma builds.

**Affected component**

xz-utils / liblzma, versions 5.6.0 and 5.6.1.

**Severity explanation**

The advisory carries a CVSS score of 10.0 — the maximum possible.

**Exploitability context**

Exploitation in the wild required a private key held by the threat
actor. The backdoor reached pre-release distribution channels before
discovery.

**Recommended action**

Downgrade liblzma to 5.4.x or apply your distribution's patched build.
Inventory hosts that ran an affected version and treat them as
potentially compromised.

**Detection ideas**

- Inventory liblzma versions across the fleet.
- Hash-check liblzma binaries against known-good builds.
- Watch sshd startup behavior for anomalies.

**Patch / mitigation guidance**

Pin distribution package versions to known-good releases and rebuild
from a clean mirror.

## Assumptions and Limitations

This summary is AI-assisted based on the CVE ID alone. Verify against
official advisories (NVD, vendor bulletins) before taking action.
"""


def get_sarif_mock() -> str:
    """Return the deterministic SARIF triage mock response."""
    return SARIF_MOCK


def get_terraform_mock() -> str:
    """Return the deterministic Terraform review mock response."""
    return TERRAFORM_MOCK


def get_secret_mock() -> str:
    """Return the deterministic secret-scan triage mock response."""
    return SECRET_MOCK


def get_cve_mock(has_context: bool) -> str:
    """Return the deterministic CVE summary mock response.

    has_context selects between the context-aware and context-free output so
    the disclaimer text matches reality.
    """
    return CVE_MOCK_WITH_CONTEXT if has_context else CVE_MOCK_NO_CONTEXT
