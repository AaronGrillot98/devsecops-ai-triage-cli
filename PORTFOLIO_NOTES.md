# Portfolio Notes

The README is intentionally focused on the tool itself so the repo reads
as a real internal-tool open-source release. This file collects the
career-oriented framing for resumes, portfolio reviews, and interview
conversations.

## Skills Demonstrated

- Python CLI development (argparse, typed dataclasses, minimal dependencies)
- Claude API integration (system + user prompts, error handling, mock mode)
- SARIF v2.1.0 parsing (multi-run, rules metadata, CWE-aware sorting)
- Terraform security review (HCL block extraction, line-accurate risk
  detection across public/IAM/encryption/logging categories)
- Secret management (parse-time redaction, no-leakage invariant,
  urgency classification by prefix, rule, and path)
- CI/CD automation (GitHub Actions: ruff, mypy, pytest)
- Defensive security workflow design (no offensive tradecraft; always
  recommend verification against source-of-truth tools)
- Documentation for multiple audiences (developer README, beginner
  setup guide, screenshots checklist, security policy, disclaimer,
  Claude Code skill / subagent)

## Resume Bullet Examples

- Built a Python DevSecOps CLI using the Claude API to triage SARIF
  findings, review Terraform security configurations, prioritize secret
  rotation from scan results, and summarize CVEs with defensive context.
- Implemented typed parser pipelines with dataclass-driven prompt
  construction, secret redaction at parse time, mock mode for offline
  demos, and comprehensive edge-case test coverage (multi-run SARIF,
  malformed inputs, duplicate-secret detection).
- Designed CI with linting (ruff), type checking (mypy), and pytest;
  shipped a reusable Claude Code skill and subagent for DevSecOps
  triage workflows.

## Interview Talking Points

- **Why AI-assisted triage helps DevSecOps teams scale.** Scanners
  generate volume; engineers cannot read every finding. AI does not
  replace the scanner — it triages, prioritizes, and explains.
- **Why mock mode matters.** Demos, CI runs, and onboarding all need
  to work without an API key. Mock mode also forces the parser to be
  a real, testable layer instead of a thin wrapper around the prompt.
- **How SARIF fits into GitHub code scanning.** SARIF is the lingua
  franca for static-analysis results. CodeQL, Semgrep, and CodeScanning
  upload SARIF. The tool slots in downstream of any of them.
- **Why secret values must never appear in logs, output, or prompt
  text.** A redacted secret in a log file is still a leak if the log is
  shipped to an aggregator. The redaction has to happen at parse time
  so no downstream code sees the raw value. The test suite asserts the
  no-leakage invariant explicitly.
- **Where AI analysis helps and where it does not.** Helps with
  prioritization, explanation, and developer communication. Does not
  replace definitive vulnerability confirmation, exploitability
  analysis, or compliance certification.
- **How this tool could integrate into a CI/CD pipeline.** Run on
  every PR; upload the rendered report as a GitHub Actions artifact;
  optionally post it as a PR comment; alert on critical-tier secret
  findings via Slack.

## Target Roles

- DevSecOps Engineer
- Cloud Security Engineer
- DevSecOps Engineer
- Platform Security Engineer
- Security Automation Engineer
- Defense / aerospace-adjacent engineering roles that value clear,
  documented, auditable security tooling.
