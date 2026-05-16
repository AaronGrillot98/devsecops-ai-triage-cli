"""`secai cve summarize` command handler."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..claude_client import ClaudeClientError, call_claude
from ..mock_responses import get_cve_mock
from ..output import format_markdown, print_output, save_output
from ..prompts.cve_prompts import CVE_SYSTEM_PROMPT, CvePromptInput, build_cve_summary_prompt


def run(args: argparse.Namespace) -> int:
    """Summarize a CVE. Returns a shell exit code."""
    context_text: str | None = None
    if args.context:
        context_path = Path(args.context)
        if not context_path.exists():
            print(f"Error: context file not found: {context_path}")
            return 2
        try:
            context_text = context_path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"Error: could not read context file: {exc}")
            return 2

    prompt_input = CvePromptInput(cve_id=args.cve_id, context_text=context_text)
    user_prompt = build_cve_summary_prompt(prompt_input)

    if args.mock:
        body = get_cve_mock(has_context=context_text is not None)
    else:
        try:
            body = call_claude(CVE_SYSTEM_PROMPT, user_prompt)
        except ClaudeClientError as exc:
            print(f"Error: {exc}")
            return 1

    document = format_markdown(f"CVE Summary: {args.cve_id}", body)
    print_output(document, args.output)
    if args.save:
        save_output(document, args.save)
    return 0
