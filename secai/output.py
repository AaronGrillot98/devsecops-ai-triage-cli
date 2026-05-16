"""Output formatting helpers shared by all command handlers."""

from __future__ import annotations

import sys
from pathlib import Path


def format_markdown(title: str, content: str) -> str:
    """Wrap analysis text inside a top-level Markdown document with a title."""
    title = title.strip()
    body = content.strip()
    if not title.startswith("#"):
        title = f"# {title}"
    return f"{title}\n\n{body}\n"


def save_output(content: str, path: str) -> None:
    """Write content to disk, creating parent directories as needed.

    Prints a one-line confirmation so the user knows where the file landed.
    """
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    print(f"Saved report to: {target.resolve()}")


def print_output(content: str, output_format: str) -> None:
    """Print to stdout. Only 'markdown' is supported today.

    The output_format argument is accepted for forward compatibility with future
    formats (json, html) without changing command-handler signatures.
    """
    fmt = (output_format or "markdown").lower()
    if fmt != "markdown":
        # Treat unknown formats as markdown to avoid surprising the user.
        fmt = "markdown"
    sys.stdout.write(content)
    if not content.endswith("\n"):
        sys.stdout.write("\n")
    sys.stdout.flush()
