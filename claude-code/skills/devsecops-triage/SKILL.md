---
name: devsecops-triage
description: Defensive DevSecOps triage skill — review Terraform configurations, triage SARIF findings, triage secret-scan results, and draft incident write-ups. Strictly defensive. Use when the user references a SARIF file, a .tf file, a Gitleaks JSON file, or asks for a security triage report inside a repository.
---

# DevSecOps Triage Skill

## Purpose

Help Claude Code perform **defensive** security triage tasks inside a repository. The
skill handles four task types:

1. **SARIF triage** — read a SARIF v2.1.0 file and produce a prioritized
   triage report.
2. **Terraform review** — read one or more `.tf` files and produce a
   security review with line-number references.
3. **Secret-scan triage** — read a Gitleaks JSON file, redact all secret
   values, and produce a rotation-priority triage report.
4. **Incident write-up** — draft a structured Markdown post-incident write-up
   from a free-form set of facts the user provides.

## When to use

Invoke this skill when the user:

- references a SARIF file (`*.sarif`),
- references a Terraform file or directory (`*.tf`),
- references a Gitleaks JSON output (`*.json` produced by Gitleaks),
- asks for a security triage report, a Terraform review, a secret-scan
  triage, or an incident write-up.

Do **not** invoke this skill for: offensive security tasks, exploit
development, attacker tradecraft, evasion techniques, or any request that
involves abusing leaked credentials.

## Inputs the skill expects

- A repository path or a specific file path inside the repository.
- For incident write-ups: a short free-form description of what happened.
- Optional: a path to write the rendered report to.

## Step-by-step workflows

### A. SARIF triage

1. Read the SARIF file. Verify it parses as JSON.
2. Extract: tool name, tool version, all results, all rule definitions.
3. Build summary statistics: counts by severity, by rule, by file.
4. Sort findings by severity, then by CWE criticality if tags exist.
5. Use the `prompts/sarif-triage.md` template to produce the report.
6. End the report with an Assumptions and Limitations section.

### B. Terraform review

1. Read the file or every `.tf` file in the directory.
2. Extract all `resource`, `data`, `variable`, and `provider` blocks.
3. Walk each resource for the known risk patterns (public ACL, open
   security group, wildcard IAM, missing encryption, missing logging).
4. Use the `prompts/terraform-review.md` template to produce the report.
5. Always note that this is a lightweight review and is not a replacement
   for Checkov, tfsec, or `terraform validate`.

### C. Secret-scan triage

1. Read the Gitleaks JSON file. Verify it parses as a JSON array.
2. **Redact every secret value immediately upon read.** Replace the
   `Secret` field with `first4***last4` (or `[REDACTED]` if shorter than
   10 characters). Apply the same redaction to the `Match` field.
3. Classify each finding into a rotation tier (critical, high, medium, low).
4. Use the `prompts/secret-triage.md` template to produce the report.
5. **Never** print or log the full secret value. Verify the final report
   contains zero raw secrets before returning it.

### D. Incident write-up

1. Read the user's free-form description.
2. Use the `prompts/incident-writeup.md` template to draft a structured
   write-up with sections: Summary, Timeline, Impact, Root Cause,
   Containment, Recovery, Lessons Learned, Action Items.

## Output format

Every report is clean Markdown with:

- A top-level title.
- Structured sections matching the workflow's prompt template.
- An "Assumptions and Limitations" section at the end of every report.

## Safety boundaries

- **Defensive only.** Never produce offensive exploitation steps,
  weaponized PoCs, attacker tradecraft, or evasion advice.
- **No full secret values.** All secret values must arrive redacted at
  the prompt and remain redacted in the report.
- **No invention.** Do not introduce findings, CVEs, file paths, or
  configurations that are not present in the input.
- **Verify recommendations.** Tell the user to validate findings against
  source-of-truth tools (the scanner, Checkov/tfsec, the official NVD
  entry, the cloud provider audit log) before acting.

## Report template

```markdown
# {Workflow Name} Report

## Executive Summary
- (high-level totals and headline risk)

## Findings
| # | ... |
|---|-----|

## Detailed Analysis
- (per-finding explanation)

## Remediation
- (concrete, prioritized actions)

## Assumptions and Limitations
- (what the report assumes; what it cannot determine; recommend verification)
```

## Example invocations

- "Triage `examples/sarif/sample.sarif` and tell me which findings to
  fix first."
- "Review `infra/aws/main.tf` for security risks and give me a
  checklist."
- "Read `secret-scan.json` and tell me which secrets need to be rotated
  today."
- "Draft a post-incident write-up: a developer pushed an AWS key to a
  public repository at 14:00 UTC; we rotated the key by 14:45 UTC."

## Review checklist

Before returning a report, verify:

- [ ] The report has an Assumptions and Limitations section.
- [ ] No full secret values appear anywhere in the report.
- [ ] No offensive exploitation steps appear anywhere in the report.
- [ ] Every finding cites a file (and line where available).
- [ ] The recommendation set is prioritized, not just listed.
- [ ] The user is told to verify against source-of-truth tools.
