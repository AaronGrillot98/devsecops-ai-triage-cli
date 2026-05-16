"""Tests for the SARIF parser."""

from __future__ import annotations

import pytest

from secai.parsers.sarif_parser import SarifParseError, parse_sarif_file, parse_sarif_text


def test_happy_path_sample_file(sample_sarif_path):
    report = parse_sarif_file(sample_sarif_path)
    assert report.tool_name == "SecurityScanner"
    assert report.tool_version == "1.0.0"
    assert report.total_findings == 8
    assert report.findings_by_severity == {"error": 2, "warning": 3, "note": 2, "none": 1}
    assert report.findings_by_rule["SEC001"] == 1
    assert report.findings_by_rule["SEC003"] == 3
    assert report.findings_by_file["src/auth/login.py"] == 2
    assert any(f.rule_id == "SEC001" and f.level == "error" for f in report.findings)
    # The first finding after sort should be the highest-criticality one.
    assert report.findings[0].level == "error"
    rule_meta = report.rules_metadata["SEC001"]
    assert "parameterized" in (rule_meta["help_text"] or "")


def test_multiple_runs(make_sarif):
    runs = [
        {
            "tool": {
                "driver": {
                    "name": "ToolA",
                    "version": "1.0",
                    "rules": [],
                }
            },
            "results": [
                {
                    "ruleId": "R1",
                    "level": "error",
                    "message": {"text": "first run finding"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "a.py"},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            ],
        },
        {
            "tool": {
                "driver": {
                    "name": "ToolB",
                    "version": "2.0",
                    "rules": [],
                }
            },
            "results": [
                {
                    "ruleId": "R2",
                    "level": "warning",
                    "message": {"text": "second run finding"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "b.py"},
                                "region": {"startLine": 2},
                            }
                        }
                    ],
                }
            ],
        },
    ]
    report = parse_sarif_text(make_sarif(runs=runs))
    assert report.total_findings == 2
    rule_ids = {f.rule_id for f in report.findings}
    assert rule_ids == {"R1", "R2"}


def test_empty_results(make_sarif):
    runs = [{"tool": {"driver": {"name": "X", "version": "1"}}, "results": []}]
    report = parse_sarif_text(make_sarif(runs=runs))
    assert report.total_findings == 0
    assert report.findings == []
    assert report.findings_by_severity == {}


def test_missing_rules_metadata(make_sarif):
    runs = [
        {
            "tool": {"driver": {"name": "X", "version": "1"}},
            "results": [
                {
                    "ruleId": "R1",
                    "level": "warning",
                    "message": {"text": "no rule metadata for me"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "x.py"},
                                "region": {"startLine": 5},
                            }
                        }
                    ],
                }
            ],
        }
    ]
    report = parse_sarif_text(make_sarif(runs=runs))
    assert report.total_findings == 1
    assert report.findings[0].cwe_tags == []
    assert report.rules_metadata == {}


def test_malformed_locations(make_sarif):
    runs = [
        {
            "tool": {"driver": {"name": "X", "version": "1"}},
            "results": [
                {"ruleId": "R1", "level": "warning", "message": {"text": "no location"}},
                {
                    "ruleId": "R2",
                    "level": "warning",
                    "message": {"text": "location without region"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "y.py"}}}],
                },
            ],
        }
    ]
    report = parse_sarif_text(make_sarif(runs=runs))
    assert report.total_findings == 2
    # No crash and locations array preserved when present.
    assert report.findings[0].locations == []
    assert report.findings[1].locations[0].file_path == "y.py"
    assert report.findings[1].locations[0].start_line is None


def test_invalid_json():
    with pytest.raises(SarifParseError):
        parse_sarif_text("{not valid json")


def test_missing_file(tmp_path):
    with pytest.raises(SarifParseError):
        parse_sarif_file(tmp_path / "does-not-exist.sarif")


def test_top_level_not_object():
    with pytest.raises(SarifParseError):
        parse_sarif_text("[]")
