"""Thin wrapper around the Anthropic Python SDK.

The wrapper centralizes the model name, max-token limit, and error handling so
the command handlers stay focused on parsing and presentation.
"""

from __future__ import annotations

from .config import DEFAULT_MODEL, MAX_TOKENS, load_api_key


class ClaudeClientError(RuntimeError):
    """Raised when the Anthropic API call cannot be completed."""


def call_claude(system_prompt: str, user_prompt: str) -> str:
    """Send a single request to Claude and return the text content.

    Raises ClaudeClientError with a user-friendly message on any failure so
    the CLI can render it without leaking a Python traceback.
    """
    api_key = load_api_key()
    if not api_key:
        raise ClaudeClientError(
            "ANTHROPIC_API_KEY is not set. Create a .env file from .env.example "
            "or run the command with --mock to skip the API call."
        )

    try:
        from anthropic import Anthropic
    except ImportError as exc:
        raise ClaudeClientError(
            "The 'anthropic' package is not installed. Run: pip install -r requirements.txt"
        ) from exc

    try:
        client = Anthropic(api_key=api_key)
        message = client.messages.create(
            model=DEFAULT_MODEL,
            max_tokens=MAX_TOKENS,
            system=system_prompt,
            messages=[{"role": "user", "content": user_prompt}],
        )
    except Exception as exc:  # noqa: BLE001 - SDK raises many concrete types
        raise ClaudeClientError(f"Claude API call failed: {exc}") from exc

    parts: list[str] = []
    for block in message.content:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
    if not parts:
        raise ClaudeClientError("Claude returned an empty response.")
    return "\n".join(parts).strip()
