# Security Policy

## Purpose

`devsecops-ai-triage-cli` exists to help security engineers, developers,
and platform teams triage **defensive** security findings faster. It does
not perform offensive security, exploitation, or attack simulation.

## API Key Handling

- The Anthropic API key is loaded from the `ANTHROPIC_API_KEY`
  environment variable or a local `.env` file via `python-dotenv`.
- The key is **never logged** by this tool.
- The key is **never written to any report** or saved file.
- `--mock` mode does not load or transmit the API key.

## No Hardcoded Secrets

There are no hardcoded credentials in the source code. The `.env.example`
file ships with a placeholder string that the CLI explicitly treats as
"not configured".

## Secret Redaction Guarantee

When the secret-scan triage workflow reads a Gitleaks JSON file:

1. The parser redacts every `Secret` value immediately on read. The
   form is `first4***last4` for secrets of 10+ characters, or
   `[REDACTED]` for shorter values.
2. The `Match` field is redacted using the same substitution before any
   downstream code sees it.
3. The redacted form is the only form attached to the
   `SecretFinding` dataclass — there is no codepath where the raw
   secret reaches the prompt builder, the output formatter, the
   Claude API client, or any log.
4. The test suite asserts the no-leakage invariant by converting the
   full `SecretScanReport` to `repr()` and `str()` and verifying that
   no raw secret from the example fixture appears.

## Responsible Usage

- Do not upload production logs, real secrets, or proprietary source
  code to any third-party API (including Anthropic's) without
  authorization from your security team.
- Redact sensitive data before passing inputs to this tool.
- The AI-generated output is **advisory**, not authoritative. Verify
  against the source-of-truth tool: the scanner itself, Checkov, tfsec,
  the NVD entry, the cloud-provider audit log, or a human reviewer.

## Reporting a Vulnerability

If you find a security issue in this repository:

1. Do not open a public GitHub issue.
2. Email the maintainer at `security@example.com` (replace with your
   real contact before publishing).
3. Include a clear description, a minimal reproduction, and the
   versions of `secai` and Python in use.
4. You can expect an acknowledgement within five business days.

## Limitations

- AI-generated security analysis is a triage and explanation aid,
  not a substitute for professional security review, penetration
  testing, or compliance audit.
- The Terraform reviewer detects a fixed set of well-known patterns.
  It is intentionally narrower than Checkov / tfsec and should not be
  used as your only Terraform security control.
- The secret-scan triage trusts the Gitleaks classification of "this is
  a secret". It does not perform its own entropy scoring or live
  credential validation.
