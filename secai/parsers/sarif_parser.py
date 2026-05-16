"""SARIF v2.1.0 parser.

Extracts tool metadata, all results, and rule definitions into a typed
SarifReport. The parser is tolerant of the common deviations real scanners
produce: missing rules metadata, missing physical locations, multiple runs,
and empty results arrays.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


class SarifParseError(ValueError):
    """Raised when the input is not parseable as SARIF JSON."""


# CWEs that warrant escalating a finding above its SARIF level. The list is
# deliberately short and well-known so it can be reviewed at a glance.
_HIGH_CRITICALITY_CWES = {
    "CWE-22",  # path traversal
    "CWE-78",  # OS command injection
    "CWE-79",  # cross-site scripting
    "CWE-89",  # SQL injection
    "CWE-94",  # code injection
    "CWE-287",  # improper authentication
    "CWE-352",  # CSRF
    "CWE-502",  # deserialization of untrusted data
    "CWE-611",  # XXE
    "CWE-798",  # hardcoded credentials
}


_SEVERITY_RANK = {"error": 0, "warning": 1, "note": 2, "none": 3}


@dataclass
class SarifLocation:
    """One physical location attached to a SARIF result."""

    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    snippet: str | None = None


@dataclass
class SarifFinding:
    """One result entry from a SARIF run."""

    rule_id: str
    level: str
    message: str
    locations: list[SarifLocation] = field(default_factory=list)
    cwe_tags: list[str] = field(default_factory=list)
    security_severity: float | None = None


@dataclass
class SarifReport:
    """All information extracted from a SARIF file."""

    tool_name: str
    tool_version: str
    total_findings: int
    findings_by_severity: dict[str, int]
    findings_by_rule: dict[str, int]
    findings_by_file: dict[str, int]
    findings: list[SarifFinding]
    rules_metadata: dict[str, dict]


def parse_sarif_file(path: str | Path) -> SarifReport:
    """Parse a SARIF file from disk into a SarifReport."""
    file_path = Path(path)
    if not file_path.exists():
        raise SarifParseError(f"SARIF file not found: {file_path}")
    try:
        raw = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SarifParseError(f"Could not read SARIF file: {exc}") from exc
    return parse_sarif_text(raw)


def parse_sarif_text(text: str) -> SarifReport:
    """Parse a SARIF JSON string into a SarifReport."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SarifParseError(f"Invalid SARIF JSON: {exc.msg} at line {exc.lineno}") from exc
    if not isinstance(document, dict):
        raise SarifParseError("Top-level SARIF document must be a JSON object.")

    runs = document.get("runs")
    if not isinstance(runs, list) or not runs:
        return SarifReport(
            tool_name="unknown",
            tool_version="unknown",
            total_findings=0,
            findings_by_severity={},
            findings_by_rule={},
            findings_by_file={},
            findings=[],
            rules_metadata={},
        )

    tool_name = "unknown"
    tool_version = "unknown"
    all_findings: list[SarifFinding] = []
    rules_metadata: dict[str, dict] = {}

    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        if tool_name == "unknown" and driver.get("name"):
            tool_name = str(driver.get("name"))
        if tool_version == "unknown" and driver.get("version"):
            tool_version = str(driver.get("version"))

        run_rules = _extract_rules(driver.get("rules"))
        for rule_id, meta in run_rules.items():
            rules_metadata.setdefault(rule_id, meta)

        results = run.get("results")
        if not isinstance(results, list):
            continue

        for result in results:
            finding = _parse_result(result, run_rules)
            if finding is not None:
                all_findings.append(finding)

    all_findings.sort(key=_finding_sort_key)

    findings_by_severity: dict[str, int] = {}
    findings_by_rule: dict[str, int] = {}
    findings_by_file: dict[str, int] = {}
    for finding in all_findings:
        findings_by_severity[finding.level] = findings_by_severity.get(finding.level, 0) + 1
        findings_by_rule[finding.rule_id] = findings_by_rule.get(finding.rule_id, 0) + 1
        for loc in finding.locations:
            if loc.file_path:
                findings_by_file[loc.file_path] = findings_by_file.get(loc.file_path, 0) + 1

    return SarifReport(
        tool_name=tool_name,
        tool_version=tool_version,
        total_findings=len(all_findings),
        findings_by_severity=findings_by_severity,
        findings_by_rule=findings_by_rule,
        findings_by_file=findings_by_file,
        findings=all_findings,
        rules_metadata=rules_metadata,
    )


def _extract_rules(rules_list: object) -> dict[str, dict]:
    """Build a rule_id -> metadata mapping from a SARIF rules array."""
    out: dict[str, dict] = {}
    if not isinstance(rules_list, list):
        return out
    for rule in rules_list:
        if not isinstance(rule, dict):
            continue
        rule_id = rule.get("id")
        if not isinstance(rule_id, str):
            continue
        short_desc = _text_of(rule.get("shortDescription"))
        full_desc = _text_of(rule.get("fullDescription"))
        help_obj = rule.get("help") or {}
        help_text = help_obj.get("text") if isinstance(help_obj, dict) else None
        help_markdown = help_obj.get("markdown") if isinstance(help_obj, dict) else None
        default_config = rule.get("defaultConfiguration") or {}
        default_level = default_config.get("level") if isinstance(default_config, dict) else None
        properties = rule.get("properties") or {}
        tags = properties.get("tags") if isinstance(properties, dict) else None
        if not isinstance(tags, list):
            tags = []
        security_severity = None
        if isinstance(properties, dict) and "security-severity" in properties:
            try:
                security_severity = float(properties["security-severity"])
            except (TypeError, ValueError):
                security_severity = None
        out[rule_id] = {
            "short_description": short_desc,
            "full_description": full_desc,
            "help_text": help_text,
            "help_markdown": help_markdown,
            "default_level": default_level,
            "tags": [str(t) for t in tags],
            "security_severity": security_severity,
        }
    return out


def _parse_result(result: object, run_rules: dict[str, dict]) -> SarifFinding | None:
    """Convert one SARIF result dict into a SarifFinding."""
    if not isinstance(result, dict):
        return None
    rule_id = result.get("ruleId")
    if not isinstance(rule_id, str):
        rule_id = "(unknown-rule)"

    rule_meta = run_rules.get(rule_id, {})
    level = result.get("level")
    if not isinstance(level, str):
        level = rule_meta.get("default_level") if isinstance(rule_meta, dict) else None
    if not isinstance(level, str):
        level = "warning"

    message = _text_of(result.get("message")) or ""
    locations = _parse_locations(result.get("locations"))

    tags = rule_meta.get("tags", []) if isinstance(rule_meta, dict) else []
    cwe_tags = [t for t in tags if isinstance(t, str) and t.upper().startswith("CWE-")]
    security_severity = rule_meta.get("security_severity") if isinstance(rule_meta, dict) else None

    return SarifFinding(
        rule_id=rule_id,
        level=level,
        message=message,
        locations=locations,
        cwe_tags=cwe_tags,
        security_severity=security_severity,
    )


def _parse_locations(locations: object) -> list[SarifLocation]:
    """Pull file paths, line ranges, and snippets out of SARIF locations."""
    out: list[SarifLocation] = []
    if not isinstance(locations, list):
        return out
    for loc in locations:
        if not isinstance(loc, dict):
            continue
        physical = loc.get("physicalLocation")
        if not isinstance(physical, dict):
            out.append(SarifLocation())
            continue
        artifact = physical.get("artifactLocation") or {}
        file_path = artifact.get("uri") if isinstance(artifact, dict) else None
        region = physical.get("region") or {}
        if not isinstance(region, dict):
            region = {}
        start_line = region.get("startLine")
        end_line = region.get("endLine")
        snippet_obj = region.get("snippet") or {}
        snippet = snippet_obj.get("text") if isinstance(snippet_obj, dict) else None
        out.append(
            SarifLocation(
                file_path=str(file_path) if isinstance(file_path, str) else None,
                start_line=int(start_line) if isinstance(start_line, int) else None,
                end_line=int(end_line) if isinstance(end_line, int) else None,
                snippet=str(snippet) if isinstance(snippet, str) else None,
            )
        )
    return out


def _text_of(field_value: object) -> str | None:
    """Return the ``.text`` member of a SARIF multi-format string object."""
    if isinstance(field_value, dict):
        text = field_value.get("text")
        if isinstance(text, str):
            return text
    return None


def _finding_sort_key(finding: SarifFinding) -> tuple[int, int, str]:
    """Sort by severity, then by CWE criticality, then by rule id."""
    sev = _SEVERITY_RANK.get(finding.level, 99)
    cwe_boost = 0
    for tag in finding.cwe_tags:
        if tag.upper() in _HIGH_CRITICALITY_CWES:
            cwe_boost = -1
            break
    return (sev, cwe_boost, finding.rule_id)
