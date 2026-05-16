"""`secai sarif triage` command handler."""

from __future__ import annotations

import argparse
from dataclasses import asdict

from ..claude_client import ClaudeClientError, call_claude
from ..mock_responses import get_sarif_mock
from ..output import format_markdown, print_output, save_output
from ..parsers.sarif_parser import SarifParseError, parse_sarif_file
from ..prompts.sarif_prompts import (
    SARIF_SYSTEM_PROMPT,
    SarifPromptInput,
    build_sarif_triage_prompt,
)

TOP_FINDINGS = 10


def run(args: argparse.Namespace) -> int:
    """Triage a SARIF file. Returns a shell exit code."""
    try:
        report = parse_sarif_file(args.file)
    except SarifParseError as exc:
        print(f"Error: {exc}")
        return 2

    prompt_input = SarifPromptInput(
        tool_name=report.tool_name,
        tool_version=report.tool_version,
        total_findings=report.total_findings,
        findings_by_severity=report.findings_by_severity,
        findings_by_rule=report.findings_by_rule,
        findings_by_file=report.findings_by_file,
        top_findings=[
            {
                "rule_id": f.rule_id,
                "level": f.level,
                "message": f.message,
                "cwe_tags": f.cwe_tags,
                "locations": [asdict(loc) for loc in f.locations],
            }
            for f in report.findings[:TOP_FINDINGS]
        ],
        rules_metadata=report.rules_metadata,
    )

    user_prompt = build_sarif_triage_prompt(prompt_input)

    if args.mock:
        body = get_sarif_mock()
    else:
        try:
            body = call_claude(SARIF_SYSTEM_PROMPT, user_prompt)
        except ClaudeClientError as exc:
            print(f"Error: {exc}")
            return 1

    document = format_markdown("SARIF Triage Report", body)
    print_output(document, args.output)
    if args.save:
        save_output(document, args.save)
    return 0
