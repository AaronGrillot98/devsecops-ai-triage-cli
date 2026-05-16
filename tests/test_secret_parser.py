"""Tests for the Gitleaks parser, including the no-leakage redaction invariant."""

from __future__ import annotations

import pytest

from secai.parsers.secret_parser import (
    SecretScanParseError,
    parse_gitleaks_file,
    parse_gitleaks_text,
    redact_secret_value,
)


def test_happy_path_sample(sample_gitleaks_path):
    report = parse_gitleaks_file(sample_gitleaks_path)
    assert report.total_findings == 8
    assert report.unique_secrets >= 6  # at least one duplicate folded in
    tiers = report.findings_by_urgency
    assert tiers.get("critical", 0) >= 2
    assert tiers.get("high", 0) >= 2
    assert any(f.urgency_tier == "critical" for f in report.findings)
    assert all("AKIAIOSFODNN7FAKE001" not in f.redacted_secret for f in report.findings)


def test_redaction_long_secret():
    assert redact_secret_value("AKIAIOSFODNN7EXAMPLE") == "AKIA***MPLE"


def test_redaction_short_secret():
    assert redact_secret_value("abc123") == "[REDACTED]"
    assert redact_secret_value("") == "[REDACTED]"


def test_redaction_in_match_field(make_gitleaks):
    entries = [
        {
            "RuleID": "aws-access-token",
            "Description": "AWS Access Key",
            "File": "src/cfg.py",
            "StartLine": 1,
            "EndLine": 1,
            "Commit": "abc",
            "Author": "dev@example.com",
            "Date": "2026-01-01T00:00:00Z",
            "Match": 'KEY = "AKIAIOSFODNN7FAKE001"',
            "Secret": "AKIAIOSFODNN7FAKE001",
        }
    ]
    report = parse_gitleaks_text(make_gitleaks(entries))
    assert report.findings[0].redacted_secret == "AKIA***E001"
    assert "AKIAIOSFODNN7FAKE001" not in report.findings[0].redacted_match
    assert "AKIA***E001" in report.findings[0].redacted_match


def test_no_secret_leakage_in_repr(sample_gitleaks_path):
    report = parse_gitleaks_file(sample_gitleaks_path)
    blob = repr(report) + str(report)
    for raw in (
        "AKIAIOSFODNN7FAKE001",
        "ghp_FAKE1234567890abcdef1234567890abcd",
        "xoxb-FAKE-TOKEN-1234567890-do-not-use",
        "FAKE-API-KEY-DO-NOT-USE-9c0f31e8a4b1",
        "FAKEKEYDATA-DO-NOT-USE-thisIsADemoStringOnly",
    ):
        assert raw not in blob, f"Raw secret leaked into report repr: {raw}"


def test_urgency_classification(make_gitleaks):
    entries = [
        {
            "RuleID": "aws",
            "Description": "AWS",
            "File": "src/a.py",
            "StartLine": 1,
            "EndLine": 1,
            "Commit": "",
            "Author": "",
            "Date": "",
            "Match": "AKIAFAKE1234567890QQ",
            "Secret": "AKIAFAKE1234567890QQ",
        },
        {
            "RuleID": "gh-pat",
            "Description": "GitHub PAT",
            "File": "scripts/x.sh",
            "StartLine": 1,
            "EndLine": 1,
            "Commit": "",
            "Author": "",
            "Date": "",
            "Match": "ghp_FAKE1234567890abcdef1234567890abcd",
            "Secret": "ghp_FAKE1234567890abcdef1234567890abcd",
        },
        {
            "RuleID": "generic",
            "Description": "Generic Token",
            "File": "tests/fixtures/keys.json",
            "StartLine": 1,
            "EndLine": 1,
            "Commit": "",
            "Author": "",
            "Date": "",
            "Match": "TOKEN=plausible_fake_value_xyz",
            "Secret": "plausible_fake_value_xyz",
        },
    ]
    report = parse_gitleaks_text(make_gitleaks(entries))
    tiers = {f.rule_id: f.urgency_tier for f in report.findings}
    assert tiers["aws"] == "critical"
    assert tiers["gh-pat"] == "high"
    assert tiers["generic"] == "medium"


def test_empty_array(make_gitleaks):
    report = parse_gitleaks_text(make_gitleaks([]))
    assert report.total_findings == 0
    assert report.findings == []


def test_duplicate_detection(make_gitleaks):
    entries = [
        {
            "RuleID": "aws",
            "Description": "AWS",
            "File": "src/prod.py",
            "StartLine": 10,
            "EndLine": 10,
            "Commit": "",
            "Author": "",
            "Date": "",
            "Match": "AKIA-DUPLICATE-1234567890",
            "Secret": "AKIA-DUPLICATE-1234567890",
        },
        {
            "RuleID": "aws",
            "Description": "AWS",
            "File": "src/staging.py",
            "StartLine": 11,
            "EndLine": 11,
            "Commit": "",
            "Author": "",
            "Date": "",
            "Match": "AKIA-DUPLICATE-1234567890",
            "Secret": "AKIA-DUPLICATE-1234567890",
        },
    ]
    report = parse_gitleaks_text(make_gitleaks(entries))
    assert len(report.duplicates) == 1
    only_key = next(iter(report.duplicates))
    assert len(report.duplicates[only_key]) == 2


def test_invalid_json():
    with pytest.raises(SecretScanParseError):
        parse_gitleaks_text("not json at all")


def test_top_level_not_array():
    with pytest.raises(SecretScanParseError):
        parse_gitleaks_text("{}")
