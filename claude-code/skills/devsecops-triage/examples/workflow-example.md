# Worked Example: SARIF + Terraform + Secrets in One Session

This example walks through a realistic Claude Code session that uses the
`devsecops-triage` skill on a checked-in security scan bundle.

## Repo layout for this example

```
scan-results/
├── codeql.sarif
├── gitleaks.json
└── tf/
    └── main.tf
```

## Step 1 — SARIF triage

> **User:** Triage `scan-results/codeql.sarif` and tell me which findings
> to address in this sprint.

The skill reads the SARIF file, computes severity counts, sorts by
severity and CWE criticality, and produces a report with:

- An executive summary (8 findings, 2 errors, top rule is SQL injection).
- A table of the highest-priority findings with file/line links.
- A prioritized remediation list.
- An Assumptions and Limitations section pointing back to the CodeQL
  source-of-truth output.

## Step 2 — Terraform review

> **User:** Now review `scan-results/tf/main.tf` and give me a checklist.

The skill reads the file, extracts every `resource` / `data` / `variable`
/ `provider` block, and applies the known-risk patterns:

- Public S3 ACLs.
- Open security-group ingress on sensitive ports.
- Wildcard IAM policies.
- Missing storage encryption.
- Missing CloudTrail / Config recorder.
- Hardcoded credentials in variable defaults.

It returns a Markdown checklist of concrete remediations and reminds the
user that this is a lightweight review — not a substitute for Checkov,
tfsec, or `terraform validate`.

## Step 3 — Secret-scan triage

> **User:** Read `scan-results/gitleaks.json` and tell me which secrets
> need rotation today.

The skill redacts every secret at read time, classifies each finding
into a rotation tier (critical, high, medium, low), and produces:

- A triage summary.
- A table of findings with redacted secret values.
- Per-finding rotation timelines.
- Suggested ticket text for the critical and high findings.

The full secret value never leaves the redaction step. The report
explicitly confirms in its Assumptions and Limitations section that no
raw secrets appear in the output.

## Step 4 — Incident write-up

> **User:** Draft a post-incident write-up. A developer pushed an AWS
> access key at 14:00 UTC; we rotated it by 14:45 UTC; CloudTrail showed
> no use of the key before rotation.

The skill produces a structured write-up with Summary, Timeline, Impact,
Root Cause, Containment, Recovery, Lessons Learned, and Action Items —
using only the facts the user provided and flagging the rest as
assumptions.
