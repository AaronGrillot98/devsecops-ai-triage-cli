"""Prompt builder for the Terraform security review workflow."""

from __future__ import annotations

from dataclasses import dataclass

TERRAFORM_SYSTEM_PROMPT = """You are a senior cloud security engineer performing a defensive Terraform review.
Always:
- give clear severity reasoning grounded in the configuration provided
- prefer concrete, copy-pasteable remediation snippets when relevant
- distinguish confirmed risks from heuristics with words like "likely" / "appears"
- never invent resources or rules that are not present in the input
- never provide offensive exploitation steps or attack payloads
- never reveal secret values, even partial
- recommend verification against source-of-truth tools (Checkov, tfsec,
  terraform validate, AWS Config rules)
- keep output concise but useful — favor tables and bullet lists over prose
"""


@dataclass
class TerraformPromptInput:
    """Pre-parsed risks and resource summary passed to the Terraform prompt."""

    files_reviewed: list[str]
    resource_count: int
    resources_by_type: dict[str, int]
    risk_findings: list[dict]
    risks_by_category: dict[str, int]


def build_terraform_review_prompt(data: TerraformPromptInput) -> str:
    """Build the user prompt that asks Claude to review a Terraform config."""
    files_text = "\n".join(f"- {f}" for f in data.files_reviewed) or "- (no files)"

    resources_text = "\n".join(
        f"- {rtype}: {count}"
        for rtype, count in sorted(data.resources_by_type.items(), key=lambda kv: -kv[1])
    )
    resources_text = resources_text or "- (no resources)"

    risk_lines: list[str] = []
    for idx, risk in enumerate(data.risk_findings, start=1):
        risk_lines.append(
            f"{idx}. [{risk.get('severity', 'medium').upper()}] "
            f"{risk.get('category', 'unknown')} — {risk.get('resource_ref', '(unknown)')} "
            f"at {risk.get('file', '?')}:{risk.get('line_number', '?')}\n"
            f"   {risk.get('description', '')}"
        )
    risks_text = "\n".join(risk_lines) or "(no risk findings detected by the parser)"

    category_text = "\n".join(
        f"- {category}: {count}" for category, count in data.risks_by_category.items()
    )
    category_text = category_text or "- (no risk categories)"

    return f"""Review the following Terraform configuration for defensive security issues.

## Files Reviewed
{files_text}

## Resources Detected
- Total: {data.resource_count}
{resources_text}

## Pre-Detected Risk Findings
{risks_text}

## Risk Counts by Category
{category_text}

## Required output (Markdown)
1. **Security Review Summary** — total resources, total risks, headline risk.
2. **Risky Resources** — Markdown table with #, Resource, Category, Severity, Line.
3. **Public Exposure Concerns** — short paragraph or bullets.
4. **IAM Concerns** — short paragraph or bullets.
5. **Logging / Monitoring Gaps** — short paragraph or bullets.
6. **Encryption / Storage Concerns** — short paragraph or bullets.
7. **Least-Privilege Suggestions** — numbered list.
8. **Remediation Checklist** — Markdown checklist (- [ ]) of concrete actions.
9. **Assumptions and Limitations** — bullet list. Always end the report with
   this section, and explicitly note that this is a lightweight AI-assisted
   review and is not a replacement for Checkov, tfsec, or terraform validate.

Do not invent resources not in the input. Do not provide offensive
exploitation steps. Do not reveal any secret values.
"""
