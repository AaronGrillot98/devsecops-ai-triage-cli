"""`secai terraform review` command handler."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from pathlib import Path

from ..claude_client import ClaudeClientError, call_claude
from ..mock_responses import get_terraform_mock
from ..output import format_markdown, print_output, save_output
from ..parsers.terraform_reader import TerraformReadError, read_terraform
from ..prompts.terraform_prompts import (
    TERRAFORM_SYSTEM_PROMPT,
    TerraformPromptInput,
    build_terraform_review_prompt,
)


def run(args: argparse.Namespace) -> int:
    """Review a Terraform file or directory. Returns a shell exit code."""
    try:
        report = read_terraform(args.path)
    except TerraformReadError as exc:
        print(f"Error: {exc}")
        return 2

    files_reviewed = sorted({r.file for r in report.resources}) or [str(Path(args.path))]

    prompt_input = TerraformPromptInput(
        files_reviewed=files_reviewed,
        resource_count=sum(1 for r in report.resources if r.block_type == "resource"),
        resources_by_type=report.summary_stats.get("resources_by_type", {}),
        risk_findings=[asdict(r) for r in report.risk_findings],
        risks_by_category=report.summary_stats.get("risks_by_category", {}),
    )

    user_prompt = build_terraform_review_prompt(prompt_input)

    if args.mock:
        body = get_terraform_mock()
    else:
        try:
            body = call_claude(TERRAFORM_SYSTEM_PROMPT, user_prompt)
        except ClaudeClientError as exc:
            print(f"Error: {exc}")
            return 1

    document = format_markdown("Terraform Security Review", body)
    print_output(document, args.output)
    if args.save:
        save_output(document, args.save)
    return 0
