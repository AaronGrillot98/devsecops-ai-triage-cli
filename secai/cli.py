"""argparse-based entry point for the `secai` CLI.

Subcommands:
  secai sarif triage <file> [--mock] [--output markdown] [--save <path>]
  secai terraform review <file-or-dir> [--mock] [--output markdown] [--save <path>]
  secai secrets triage <file> [--mock] [--output markdown] [--save <path>]
  secai cve summarize <cve-id> [--context <file>] [--mock] [--output markdown] [--save <path>]
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .commands import cve as cve_cmd
from .commands import sarif as sarif_cmd
from .commands import secrets as secrets_cmd
from .commands import terraform as terraform_cmd


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    """Attach the flags every subcommand shares."""
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Run the parser pipeline but skip the API call. Returns a deterministic mock response.",
    )
    parser.add_argument(
        "--output",
        default="markdown",
        choices=["markdown"],
        help="Output format. Only 'markdown' is supported today.",
    )
    parser.add_argument(
        "--save",
        default=None,
        help="Optional path to save the rendered report.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the full argument parser."""
    parser = argparse.ArgumentParser(
        prog="secai",
        description="Claude-powered defensive security triage CLI.",
    )
    parser.add_argument("--version", action="version", version=f"secai {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # sarif
    sarif_parser = subparsers.add_parser("sarif", help="SARIF triage commands.")
    sarif_sub = sarif_parser.add_subparsers(dest="action", required=True)
    sarif_triage = sarif_sub.add_parser("triage", help="Triage a SARIF file.")
    sarif_triage.add_argument("file", help="Path to a SARIF v2.1.0 JSON file.")
    _add_common_flags(sarif_triage)
    sarif_triage.set_defaults(func=sarif_cmd.run)

    # terraform
    tf_parser = subparsers.add_parser("terraform", help="Terraform review commands.")
    tf_sub = tf_parser.add_subparsers(dest="action", required=True)
    tf_review = tf_sub.add_parser("review", help="Review a Terraform file or directory.")
    tf_review.add_argument("path", help="Path to a .tf file or a directory containing .tf files.")
    _add_common_flags(tf_review)
    tf_review.set_defaults(func=terraform_cmd.run)

    # secrets
    secrets_parser = subparsers.add_parser("secrets", help="Secret scan triage commands.")
    secrets_sub = secrets_parser.add_subparsers(dest="action", required=True)
    secrets_triage = secrets_sub.add_parser("triage", help="Triage a Gitleaks JSON file.")
    secrets_triage.add_argument("file", help="Path to a Gitleaks-format JSON file.")
    _add_common_flags(secrets_triage)
    secrets_triage.set_defaults(func=secrets_cmd.run)

    # cve
    cve_parser = subparsers.add_parser("cve", help="CVE summary commands.")
    cve_sub = cve_parser.add_subparsers(dest="action", required=True)
    cve_summarize = cve_sub.add_parser("summarize", help="Summarize a CVE.")
    cve_summarize.add_argument("cve_id", help="CVE identifier, e.g. CVE-2024-3094.")
    cve_summarize.add_argument(
        "--context",
        default=None,
        help="Optional path to a text file with advisory/context information.",
    )
    _add_common_flags(cve_summarize)
    cve_summarize.set_defaults(func=cve_cmd.run)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse argv and dispatch to the chosen subcommand."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 1
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
