"""Runtime configuration: API key loading and model defaults."""

from __future__ import annotations

import os

from dotenv import load_dotenv

DEFAULT_MODEL = "claude-sonnet-4-20250514"
MAX_TOKENS = 4096


def load_api_key() -> str | None:
    """Load the Anthropic API key from .env or the process environment.

    Returns None if no key is configured. Callers decide whether to error.
    """
    load_dotenv(override=False)
    key = os.environ.get("ANTHROPIC_API_KEY")
    if key and key.strip() and key.strip() != "your-api-key-here":
        return key.strip()
    return None
