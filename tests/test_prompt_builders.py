"""Tests for the prompt builder functions."""

from __future__ import annotations

from secai.prompts.cve_prompts import CvePromptInput, build_cve_summary_prompt
from secai.prompts.sarif_prompts import SarifPromptInput, build_sarif_triage_prompt
from secai.prompts.secret_prompts import SecretPromptInput, build_secret_triage_prompt
from secai.prompts.terraform_prompts import (
    TerraformPromptInput,
    build_terraform_review_prompt,
)


def test_sarif_prompt_contains_tool_and_guardrails():
    data = SarifPromptInput(
        tool_name="CodeQL",
        tool_version="2.16.0",
        total_findings=1,
        findings_by_severity={"error": 1},
        findings_by_rule={"R1": 1},
        findings_by_file={"x.py": 1},
        top_findings=[
            {
                "rule_id": "R1",
                "level": "error",
                "message": "SQL injection in handler",
                "cwe_tags": ["CWE-89"],
                "locations": [{"file_path": "x.py", "start_line": 10, "snippet": "SELECT * "}],
            }
        ],
        rules_metadata={
            "R1": {
                "short_description": "SQL injection",
                "help_text": "Use parameterized queries.",
            }
        },
    )
    prompt = build_sarif_triage_prompt(data)
    assert isinstance(prompt, str) and prompt
    assert "CodeQL" in prompt
    assert "CWE-89" in prompt
    assert "do not invent evidence" in prompt.lower()


def test_terraform_prompt_contains_inputs_and_guardrails():
    data = TerraformPromptInput(
        files_reviewed=["infra/main.tf"],
        resource_count=2,
        resources_by_type={"aws_s3_bucket": 2},
        risk_findings=[
            {
                "category": "public_exposure",
                "severity": "critical",
                "line_number": 14,
                "description": "S3 bucket public-read",
                "resource_ref": "aws_s3_bucket.x",
                "file": "infra/main.tf",
            }
        ],
        risks_by_category={"public_exposure": 1},
    )
    prompt = build_terraform_review_prompt(data)
    assert "infra/main.tf" in prompt
    assert "Checkov" in prompt
    assert "do not invent" in prompt.lower()


def test_secret_prompt_contains_guardrails_and_no_full_secret():
    data = SecretPromptInput(
        total_findings=1,
        unique_secrets=1,
        findings_by_urgency={"critical": 1},
        findings=[
            {
                "rule_id": "aws",
                "description": "AWS Access Key",
                "file": "src/p.py",
                "start_line": 12,
                "commit": "abc123def456",
                "author": "dev@example.com",
                "date": "2026-01-01",
                "redacted_secret": "AKIA***E001",
                "urgency_tier": "critical",
            }
        ],
        duplicates={},
    )
    prompt = build_secret_triage_prompt(data)
    assert "AKIA***E001" in prompt
    assert "do not echo" in prompt.lower()
    assert "do not attempt to reconstruct" in prompt.lower()


def test_cve_prompt_with_and_without_context():
    with_ctx = build_cve_summary_prompt(
        CvePromptInput(cve_id="CVE-2024-3094", context_text="xz backdoor context")
    )
    assert "CVE-2024-3094" in with_ctx
    assert "xz backdoor context" in with_ctx
    assert "verify against" in with_ctx.lower()

    without_ctx = build_cve_summary_prompt(
        CvePromptInput(cve_id="CVE-2024-3094", context_text=None)
    )
    assert "AI-assisted based on the CVE ID alone" in without_ctx
