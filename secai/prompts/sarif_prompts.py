"""Prompt builder for the SARIF triage workflow."""

from __future__ import annotations

from dataclasses import dataclass

SARIF_SYSTEM_PROMPT = """You are a senior application security engineer doing defensive triage.
Produce practical, actionable security analysis.
Always:
- give clear severity reasoning grounded in the evidence provided
- provide developer-friendly explanations alongside technical detail
- recommend specific, actionable remediation steps
- distinguish confirmed facts from hypotheses with words like "likely" / "appears"
- never invent evidence that is not present in the input
- never provide offensive exploitation steps, payload code, or weaponized PoCs
- never reveal secret values, even partial
- recommend verification against source-of-truth tools (the scanner itself,
  a human reviewer, the official CWE/CVE entry)
- keep output concise but useful — favor tables and bullet lists over prose
"""


@dataclass
class SarifPromptInput:
    """Pre-sorted, pre-trimmed data passed into the SARIF prompt builder."""

    tool_name: str
    tool_version: str
    total_findings: int
    findings_by_severity: dict[str, int]
    findings_by_rule: dict[str, int]
    findings_by_file: dict[str, int]
    top_findings: list[dict]
    rules_metadata: dict[str, dict]


def build_sarif_triage_prompt(data: SarifPromptInput) -> str:
    """Build the user prompt that asks Claude to triage a SARIF report."""
    severity_lines = ", ".join(
        f"{level}: {count}" for level, count in data.findings_by_severity.items()
    )
    severity_lines = severity_lines or "(none)"

    rule_lines = "\n".join(
        f"- {rule_id}: {count} finding(s)"
        for rule_id, count in sorted(data.findings_by_rule.items(), key=lambda kv: -kv[1])
    )
    rule_lines = rule_lines or "- (no rules triggered)"

    file_lines = "\n".join(
        f"- {file}: {count} finding(s)"
        for file, count in sorted(data.findings_by_file.items(), key=lambda kv: -kv[1])[:10]
    )
    file_lines = file_lines or "- (no files attached to findings)"

    finding_blocks: list[str] = []
    for idx, finding in enumerate(data.top_findings, start=1):
        meta = data.rules_metadata.get(finding.get("rule_id", ""), {})
        short_desc = meta.get("short_description") or "(no description)"
        help_text = meta.get("help_text") or meta.get("help_markdown") or "(no rule help text)"
        cwe_tags = ", ".join(finding.get("cwe_tags", [])) or "(none)"
        locations = finding.get("locations", []) or []
        if locations:
            loc_lines = "\n".join(
                f"    - {loc.get('file_path', '(unknown file)')}:"
                f"{loc.get('start_line', '?')}"
                + (f" snippet: {loc.get('snippet')}" if loc.get("snippet") else "")
                for loc in locations
            )
        else:
            loc_lines = "    - (no physical location attached)"
        finding_blocks.append(
            f"Finding #{idx}\n"
            f"  Rule: {finding.get('rule_id', '(unknown)')}\n"
            f"  Severity: {finding.get('level', 'warning')}\n"
            f"  CWE tags: {cwe_tags}\n"
            f"  Rule description: {short_desc}\n"
            f"  Rule help: {help_text}\n"
            f"  Message: {finding.get('message', '')}\n"
            f"  Locations:\n{loc_lines}"
        )

    findings_section = "\n\n".join(finding_blocks) or "(no findings to triage)"

    return f"""Triage the following SARIF report.

## Scanner
- Tool: {data.tool_name}
- Version: {data.tool_version}

## Totals
- Total findings: {data.total_findings}
- By severity: {severity_lines}

## Counts by rule
{rule_lines}

## Top affected files
{file_lines}

## Top findings (already pre-sorted by severity and CWE criticality)
{findings_section}

## Required output (Markdown)
1. **Executive Summary** — tool, total findings, severity breakdown.
2. **Highest-Priority Findings** — Markdown table with columns:
   #, Rule, Severity, File, Line, CWE.
3. **Business / Security Impact** — per top finding.
4. **False-Positive Likelihood** — per top finding with reasoning.
5. **Prioritized Remediation Order** — ranked, with one-line reasoning each.
6. **Developer-Friendly Explanation** — short explanation of each top finding
   class in plain language.
7. **Assumptions and Limitations** — bullet list. Always end the report with
   this section.

Do not invent evidence. Do not provide offensive exploitation steps.
"""
