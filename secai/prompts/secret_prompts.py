"""Prompt builder for the secret-scan triage workflow.

Safety: this builder accepts only redacted secret values. The dataclass field
``redacted_secret`` carries the form ``ABCD***WXYZ`` produced by the parser.
The full secret value never reaches this module.
"""

from __future__ import annotations

from dataclasses import dataclass

SECRET_SYSTEM_PROMPT = """You are a senior application security engineer triaging secret-scan findings.
Always:
- treat every finding as a real leak until proven otherwise — rotation is the safe default
- give a clear rotation timeline for each finding (immediately / 24h / 1 week)
- explain the exposure risk in developer-friendly language
- distinguish confirmed leaks from probable false positives with clear reasoning
- never invent secrets, locations, or commits that are not present in the input
- never echo or attempt to reconstruct full secret values — they arrive redacted
  (e.g. ABCD***WXYZ) and must stay redacted in your response
- never provide offensive exploitation steps or instructions for abusing a leaked credential
- recommend verification against the source-of-truth tool (Gitleaks output,
  git history, the cloud provider's audit log) before closing a ticket
- keep output concise but useful — favor tables and bullet lists over prose
"""


@dataclass
class SecretPromptInput:
    """Pre-classified, already-redacted scan summary passed to the prompt."""

    total_findings: int
    unique_secrets: int
    findings_by_urgency: dict[str, int]
    findings: list[dict]
    duplicates: dict[str, list[str]]


def build_secret_triage_prompt(data: SecretPromptInput) -> str:
    """Build the user prompt that asks Claude to triage secret-scan findings."""
    urgency_text = "\n".join(
        f"- {tier}: {count}" for tier, count in data.findings_by_urgency.items()
    )
    urgency_text = urgency_text or "- (no findings)"

    finding_lines: list[str] = []
    for idx, finding in enumerate(data.findings, start=1):
        finding_lines.append(
            f"{idx}. [{finding.get('urgency_tier', 'medium').upper()}] "
            f"{finding.get('description', '(no description)')}\n"
            f"   File: {finding.get('file', '(unknown)')}:"
            f"{finding.get('start_line', '?')}\n"
            f"   Rule: {finding.get('rule_id', '(unknown-rule)')}\n"
            f"   Commit: {finding.get('commit', '(none)')[:12]}"
            f" by {finding.get('author', '(unknown author)')} on {finding.get('date', '?')}\n"
            f"   Redacted secret: {finding.get('redacted_secret', '[REDACTED]')}"
        )
    findings_text = "\n\n".join(finding_lines) or "(no findings to triage)"

    if data.duplicates:
        dup_lines = "\n".join(
            f"- {redacted}: seen at {', '.join(locs)}" for redacted, locs in data.duplicates.items()
        )
    else:
        dup_lines = "- (no duplicate secrets across files)"

    return f"""Triage the following Gitleaks scan results. All secret values are
already redacted — do not attempt to reconstruct them.

## Totals
- Total findings: {data.total_findings}
- Unique secrets: {data.unique_secrets}

## Urgency Breakdown
{urgency_text}

## Duplicate Secrets (same redacted value across multiple files)
{dup_lines}

## Findings (already pre-sorted by urgency)
{findings_text}

## Required output (Markdown)
1. **Triage Summary** — totals and breakdown by urgency.
2. **Findings by Urgency** — Markdown table with columns:
   #, Tier, Type, File, Line, Redacted.
3. **Rotation Priority and Recommended Action** — per finding, including
   the rotation timeline (immediately / 24h / 1 week).
4. **Exposure Risk Assessment** — short paragraph per finding covering
   public-path exposure and main-branch history exposure.
5. **Developer-Safe Explanation** — short paragraph in plain language about
   what "leaked credential" means and why rotation is required.
6. **Suggested Ticket Text** — one Jira/issue-ready blockquote per critical
   or high finding.
7. **Assumptions and Limitations** — bullet list. Always end the report with
   this section and confirm that no full secret values appear in the output.

Do not echo full secret values. Do not provide offensive exploitation steps.
"""
