# devsecops-ai-triage-cli

**Claude-powered defensive security triage for SARIF findings, Terraform
configurations, and secret scan results.**

A Python CLI that helps security engineers, developers, and platform teams
understand defensive security findings faster by combining structured parsers
with AI-assisted analysis. It is strictly defensive — no offensive security,
no exploitation, no attack simulation.

## What This Tool Does

Four focused workflows:

- **`secai sarif triage`** — Parse a SARIF v2.1.0 file (CodeQL, Semgrep,
  etc.), sort findings by severity and CWE criticality, and produce a
  prioritized Markdown triage report.
- **`secai terraform review`** — Parse a `.tf` file or directory, flag
  well-known risk patterns (public S3 ACLs, open security groups, wildcard
  IAM, missing encryption, missing CloudTrail), and produce a security
  review with line numbers and a remediation checklist.
- **`secai secrets triage`** — Parse a Gitleaks JSON file, redact every
  secret value at parse time, classify findings into rotation tiers, and
  produce a triage report with suggested ticket text.
- **`secai cve summarize`** — Summarize a CVE for a defensive audience,
  optionally using a local context file to ground the summary.

## Why It Matters

Modern DevSecOps teams drown in scanner output and have no good way to
prioritize. AI-assisted triage gives every developer-friendly explanation
and prioritized remediation list a senior engineer would write — without
replacing the source-of-truth tools (the scanner itself, Checkov, the
NVD entry, the cloud-provider audit log).

## Architecture

```
   CLI (argparse)
        |
        v
   Parser (typed dataclass)
        |
        v
   Prompt Builder (typed dataclass -> string)
        |
        v
   Claude API (or Mock Mode)
        |
        v
   Output Formatter -> Markdown report
```

- Every workflow uses a typed dataclass for parser output and a typed
  dataclass for the prompt input. There are no untyped dictionaries
  flowing between layers.
- `--mock` skips the API call but **still runs the full parser**, so the
  tool can be demoed in CI or on a machine without an API key.
- The Claude API client is a thin wrapper around the official Anthropic
  SDK — easy to read, easy to swap.

## Quickstart

```powershell
# Windows / PowerShell
git clone https://github.com/your-handle/devsecops-ai-triage-cli.git
cd devsecops-ai-triage-cli
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -r requirements-dev.txt

# Run a mock demo — no API key required
python -m secai.cli sarif triage examples/sarif/sample.sarif --mock
```

```bash
# macOS / Linux
git clone https://github.com/your-handle/devsecops-ai-triage-cli.git
cd devsecops-ai-triage-cli
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-dev.txt

python -m secai.cli sarif triage examples/sarif/sample.sarif --mock
```

## Usage

All four workflows accept `--mock`, `--output markdown`, and
`--save <path>`.

### SARIF triage

```bash
python -m secai.cli sarif triage examples/sarif/sample.sarif --mock
python -m secai.cli sarif triage examples/sarif/sample.sarif --save outputs/my-sarif.md
```

### Terraform review

```bash
python -m secai.cli terraform review examples/terraform/main.tf --mock
python -m secai.cli terraform review examples/terraform/ --save outputs/my-tf.md
```

### Secret-scan triage

```bash
python -m secai.cli secrets triage examples/secrets/gitleaks-sample.json --mock
```

### CVE summary

```bash
python -m secai.cli cve summarize CVE-2024-3094 --context examples/cve/xz-context.txt --mock
python -m secai.cli cve summarize CVE-2024-3094 --mock
```

### Real API usage

```bash
# .env file at the project root, or set the variable in your shell:
# ANTHROPIC_API_KEY=sk-ant-...
python -m secai.cli sarif triage examples/sarif/sample.sarif
```

## Example Outputs

Pre-generated Markdown reports matching what `--mock` produces are saved
in [`outputs/`](outputs/):

- [`sarif-triage-example.md`](outputs/sarif-triage-example.md)
- [`terraform-review-example.md`](outputs/terraform-review-example.md)
- [`secret-triage-example.md`](outputs/secret-triage-example.md)
- [`cve-summary-example.md`](outputs/cve-summary-example.md)

## Project Structure

```
devsecops-ai-triage-cli/
├── secai/
│   ├── cli.py
│   ├── config.py
│   ├── claude_client.py
│   ├── output.py
│   ├── mock_responses.py
│   ├── prompts/   (one prompt module per workflow)
│   ├── parsers/   (sarif_parser, secret_parser, terraform_reader)
│   └── commands/  (one command module per workflow)
├── examples/      (realistic, safe input files for each workflow)
├── outputs/       (pre-generated example reports)
├── claude-code/   (reusable Claude Code skill + subagent)
├── tests/         (pytest suite with substantive edge cases)
└── .github/workflows/ci.yml
```

## Testing

```bash
pytest tests/ -v
ruff check secai/ tests/
ruff format --check secai/ tests/
mypy secai/parsers/ secai/prompts/ --ignore-missing-imports
```

The test suite covers the happy path **and** the cases that matter in
production:

- malformed JSON,
- missing files,
- empty inputs,
- multiple SARIF runs,
- missing rule metadata,
- malformed SARIF locations,
- secret redaction correctness (including no-leakage assertions),
- duplicate-secret detection,
- urgency classification across rule, prefix, and path,
- Terraform risk detection across the public/iam/encryption/logging
  categories,
- CLI mock-mode end-to-end, including `--save` and the no-API-key
  error path.

## Compliance

A NIST SP 800-53 Rev. 5-aligned **System Security Plan** lives at
[`SSP.md`](SSP.md). It documents the system boundary, data flow, FIPS
199 categorization (low), the implementation status of each relevant
control family, a risk assessment, and a plan of action and milestones.
The SSP is self-attested and is intended to make this tool easier to
review for use in regulated or defense/aerospace-adjacent environments.

A companion **JSIG cross-walk** at
[`compliance/JSIG-MAPPING.md`](compliance/JSIG-MAPPING.md) tailors the
SSP to a hypothetical Special Access Program (SAP) deployment per the
Joint SAP Implementation Guide — describing how the tool would operate
in an air-gapped SAPF, where the JSIG overlay raises the bar above the
commercial 800-53 baseline, and what gaps a SAP A&A package would need
to address.

## Security Boundaries

- **Defensive only.** No offensive security, no exploit generation, no
  evasion advice.
- **Secrets redacted at parse time.** The Gitleaks parser replaces every
  secret value before the data reaches the prompt builder, the output
  formatter, or any log.
- **API key not logged.** The key is loaded from `.env` or the process
  environment and never echoed.
- **No prompt-injection vectors from untrusted input** — parsed values
  are inserted into well-defined sections of the prompt, never as raw
  instructions.

## Future Roadmap

- GitHub Actions integration: post the triage report as a PR comment.
- Slack notifier for critical secret findings.
- Optional Checkov / tfsec invocation to enrich the Terraform review.
- CodeQL / Semgrep result deduplication across multiple SARIF files.
- HTML output format for sharing reports outside Markdown viewers.

## License

MIT.
