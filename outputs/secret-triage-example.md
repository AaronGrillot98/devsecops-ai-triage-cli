# Secret Scan Triage Report

## Triage Summary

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
