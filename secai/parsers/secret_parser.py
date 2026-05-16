"""Gitleaks JSON parser with mandatory secret redaction at parse time.

Safety invariant: the raw ``Secret`` value from the input never leaves this
module. Both the ``Secret`` and ``Match`` fields are redacted before being
attached to any SecretFinding. Downstream code (prompts, output, logs) only
ever sees the redacted form.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path


class SecretScanParseError(ValueError):
    """Raised when the input is not parseable as Gitleaks JSON."""


@dataclass
class SecretFinding:
    """One Gitleaks finding, redacted and classified."""

    rule_id: str
    description: str
    file: str
    start_line: int | None
    end_line: int | None
    commit: str
    author: str
    date: str
    redacted_secret: str
    redacted_match: str
    urgency_tier: str


@dataclass
class SecretScanReport:
    """Aggregated, redacted scan result."""

    total_findings: int
    unique_secrets: int
    findings_by_urgency: dict[str, int]
    findings: list[SecretFinding]
    duplicates: dict[str, list[str]] = field(default_factory=dict)


_CRITICAL_PREFIXES = ("AKIA", "ASIA")
_HIGH_PREFIXES = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-")
_TEST_PATH_HINTS = ("/test/", "/tests/", "test_", "/example", "/examples/", "/docs/")
_LOW_PATH_HINTS = ("/vendor/", "/node_modules/", ".min.js", "package-lock.json", "yarn.lock")
_PRIVATE_KEY_MARKERS = ("BEGIN RSA PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY", "BEGIN PRIVATE KEY")
_DB_URL_MARKERS = ("postgres://", "postgresql://", "mysql://", "mongodb://", "mongodb+srv://")


def parse_gitleaks_file(path: str | Path) -> SecretScanReport:
    """Parse a Gitleaks JSON file from disk into a SecretScanReport."""
    file_path = Path(path)
    if not file_path.exists():
        raise SecretScanParseError(f"Gitleaks file not found: {file_path}")
    try:
        raw = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SecretScanParseError(f"Could not read Gitleaks file: {exc}") from exc
    return parse_gitleaks_text(raw)


def parse_gitleaks_text(text: str) -> SecretScanReport:
    """Parse a Gitleaks JSON string into a SecretScanReport."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SecretScanParseError(
            f"Invalid Gitleaks JSON: {exc.msg} at line {exc.lineno}"
        ) from exc
    if not isinstance(data, list):
        raise SecretScanParseError("Gitleaks input must be a JSON array of findings.")

    findings: list[SecretFinding] = []
    duplicates_map: dict[str, list[str]] = {}

    for raw_entry in data:
        finding = _build_finding(raw_entry)
        if finding is None:
            continue
        findings.append(finding)
        location = f"{finding.file}:{finding.start_line if finding.start_line else '?'}"
        duplicates_map.setdefault(finding.redacted_secret, []).append(location)

    duplicates = {k: v for k, v in duplicates_map.items() if len(v) > 1}
    unique_secrets = len(duplicates_map)

    findings_by_urgency: dict[str, int] = {}
    for f in findings:
        findings_by_urgency[f.urgency_tier] = findings_by_urgency.get(f.urgency_tier, 0) + 1

    findings.sort(key=lambda f: _URGENCY_RANK.get(f.urgency_tier, 99))

    return SecretScanReport(
        total_findings=len(findings),
        unique_secrets=unique_secrets,
        findings_by_urgency=findings_by_urgency,
        findings=findings,
        duplicates=duplicates,
    )


_URGENCY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _build_finding(entry: object) -> SecretFinding | None:
    """Redact and classify a single Gitleaks entry."""
    if not isinstance(entry, dict):
        return None
    raw_secret = entry.get("Secret")
    if not isinstance(raw_secret, str) or not raw_secret:
        return None

    redacted_secret = redact_secret_value(raw_secret)
    raw_match = entry.get("Match")
    if isinstance(raw_match, str):
        redacted_match = _redact_match_field(raw_match, raw_secret)
    else:
        redacted_match = redacted_secret

    rule_id = _as_str(entry.get("RuleID"), default="unknown-rule")
    description = _as_str(entry.get("Description"), default="(no description)")
    file = _as_str(entry.get("File"), default="(unknown-file)")
    commit = _as_str(entry.get("Commit"), default="")
    author = _as_str(entry.get("Author"), default="")
    date = _as_str(entry.get("Date"), default="")

    start_line = entry.get("StartLine")
    end_line = entry.get("EndLine")
    start_line_int = start_line if isinstance(start_line, int) else None
    end_line_int = end_line if isinstance(end_line, int) else None

    urgency = _classify_urgency(
        raw_secret=raw_secret,
        description=description,
        rule_id=rule_id,
        file_path=file,
    )

    return SecretFinding(
        rule_id=rule_id,
        description=description,
        file=file,
        start_line=start_line_int,
        end_line=end_line_int,
        commit=commit,
        author=author,
        date=date,
        redacted_secret=redacted_secret,
        redacted_match=redacted_match,
        urgency_tier=urgency,
    )


def redact_secret_value(secret: str) -> str:
    """Return a redacted form of a secret.

    Strings of length 10 or more keep the first and last four characters with
    ``***`` in between. Shorter strings collapse to ``[REDACTED]`` because
    keeping any portion would risk exposing a meaningful fraction.
    """
    if len(secret) < 10:
        return "[REDACTED]"
    return f"{secret[:4]}***{secret[-4:]}"


def _redact_match_field(match: str, secret: str) -> str:
    """Replace every occurrence of the secret inside the match string."""
    if not match:
        return ""
    redacted = redact_secret_value(secret)
    # Use a literal replace so we never accidentally interpret regex metachars
    # that live inside the secret value.
    cleaned = match.replace(secret, redacted)
    # If the match line was wider than the secret, also collapse the surplus
    # text to keep the redacted form short and obviously safe to log.
    if len(cleaned) > 200:
        cleaned = cleaned[:200] + "..."
    return cleaned


def _classify_urgency(
    *,
    raw_secret: str,
    description: str,
    rule_id: str,
    file_path: str,
) -> str:
    """Classify a finding into critical / high / medium / low."""
    desc_lower = description.lower()
    rule_lower = rule_id.lower()
    path_lower = file_path.lower().replace("\\", "/")

    if any(marker in raw_secret for marker in _PRIVATE_KEY_MARKERS):
        return "critical"
    if any(raw_secret.startswith(p) for p in _CRITICAL_PREFIXES):
        return "critical"
    if "gcp" in rule_lower and "service" in rule_lower:
        return "critical"
    if any(raw_secret.startswith(marker) for marker in _DB_URL_MARKERS):
        return "critical"

    if any(p in path_lower for p in _LOW_PATH_HINTS):
        return "low"
    if any(hint in path_lower for hint in _TEST_PATH_HINTS):
        return "medium"

    # Strong prefix signals beat the "looks like a placeholder" hint check —
    # a real-looking ghp_/xoxb-/etc. token in a production path should stay
    # high even if the developer left the word "fake" in the surrounding text.
    if any(raw_secret.startswith(p) for p in _HIGH_PREFIXES):
        return "high"

    if any(hint in raw_secret.lower() for hint in ("test", "fake", "example", "dummy")):
        return "medium"

    if "api" in desc_lower and "key" in desc_lower:
        return "high"
    if "token" in desc_lower:
        return "high"

    if re.fullmatch(r"[A-Za-z0-9+/=_-]{20,}", raw_secret):
        return "low"
    return "medium"


def _as_str(value: object, *, default: str) -> str:
    """Coerce an optional field to str, falling back to a default."""
    if isinstance(value, str):
        return value
    if value is None:
        return default
    return str(value)
