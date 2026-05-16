"""Prompt builder for the CVE summary workflow."""

from __future__ import annotations

from dataclasses import dataclass

CVE_SYSTEM_PROMPT = """You are a senior application security engineer summarizing a published CVE
for a defensive audience.
Always:
- write a plain-English summary first, then add structured detail
- give clear severity reasoning grounded in published advisories
- distinguish confirmed facts from hypotheses with words like "likely" / "appears"
- never invent CVSS scores, affected versions, or patch levels you cannot support
- never provide offensive exploitation steps or weaponized PoCs
- recommend verification against the official NVD entry and the vendor
  advisory before acting
- keep output concise but useful
"""


@dataclass
class CvePromptInput:
    """Input data passed to the CVE summary prompt builder."""

    cve_id: str
    context_text: str | None  # contents of --context file, or None if absent


def build_cve_summary_prompt(data: CvePromptInput) -> str:
    """Build the user prompt that asks Claude to summarize a CVE."""
    if data.context_text and data.context_text.strip():
        context_block = (
            "## Provided Context\n"
            "The user supplied this advisory / context text. Use it as the primary\n"
            "source for facts in your summary.\n\n"
            f"```\n{data.context_text.strip()}\n```\n"
        )
        disclaimer_instruction = (
            "End with an Assumptions and Limitations section that tells the reader\n"
            "to verify against the official NVD entry and the vendor advisory."
        )
    else:
        context_block = (
            "## Provided Context\n"
            "No context file was supplied. Base the summary on widely-published\n"
            "information about this CVE only. If you are not confident about a\n"
            "fact, say so explicitly.\n"
        )
        disclaimer_instruction = (
            "End with an Assumptions and Limitations section that explicitly says:\n"
            '"This summary is AI-assisted based on the CVE ID alone. Verify against\n'
            'official advisories (NVD, vendor bulletins) before taking action."'
        )

    return f"""Summarize the following CVE for a defensive security audience.

## CVE
{data.cve_id}

{context_block}

## Required output (Markdown)
1. **Plain-English summary** — 2-4 sentences anyone on the team can read.
2. **Affected component** — the library, application, or platform impacted.
3. **Severity explanation** — what the CVSS score (or equivalent) means in
   operational terms.
4. **Exploitability context** — is there a public PoC? is exploitation in
   the wild reported? what preconditions are required?
5. **Recommended action** — concrete steps for a defender today.
6. **Detection ideas** — telemetry, queries, or hashes that help find
   affected hosts.
7. **Patch / mitigation guidance** — versions to upgrade to, configuration
   workarounds.
8. **Assumptions and Limitations** — bullet list. {disclaimer_instruction}

Do not provide offensive exploitation steps or PoC code.
"""
