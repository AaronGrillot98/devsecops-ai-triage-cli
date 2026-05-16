"""`secai secrets triage` command handler."""

from __future__ import annotations

import argparse
from dataclasses import asdict

from ..claude_client import ClaudeClientError, call_claude
from ..mock_responses import get_secret_mock
from ..output import format_markdown, print_output, save_output
from ..parsers.secret_parser import SecretScanParseError, parse_gitleaks_file
from ..prompts.secret_prompts import (
    SECRET_SYSTEM_PROMPT,
    SecretPromptInput,
    build_secret_triage_prompt,
)


def run(args: argparse.Namespace) -> int:
    """Triage a Gitleaks JSON file. Returns a shell exit code."""
    try:
        report = parse_gitleaks_file(args.file)
    except SecretScanParseError as exc:
        print(f"Error: {exc}")
        return 2

    prompt_input = SecretPromptInput(
        total_findings=report.total_findings,
        unique_secrets=report.unique_secrets,
        findings_by_urgency=report.findings_by_urgency,
        findings=[asdict(f) for f in report.findings],
        duplicates=report.duplicates,
    )

    user_prompt = build_secret_triage_prompt(prompt_input)

    if args.mock:
        body = get_secret_mock()
    else:
        try:
            body = call_claude(SECRET_SYSTEM_PROMPT, user_prompt)
        except ClaudeClientError as exc:
            print(f"Error: {exc}")
            return 1

    document = format_markdown("Secret Scan Triage Report", body)
    print_output(document, args.output)
    if args.save:
        save_output(document, args.save)
    return 0
