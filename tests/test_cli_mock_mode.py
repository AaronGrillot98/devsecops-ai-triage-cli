"""End-to-end CLI tests in --mock mode.

These verify that the full parser-to-output pipeline runs without an API key
and that --save writes a file.
"""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path

import pytest

from secai.cli import main


def _run(argv: list[str]) -> tuple[int, str]:
    """Invoke main(argv) and capture stdout."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(argv)
    return code, buf.getvalue()


def test_sarif_mock(sample_sarif_path, temp_output_dir):
    save_path = temp_output_dir / "out.md"
    code, out = _run(
        [
            "sarif",
            "triage",
            str(sample_sarif_path),
            "--mock",
            "--save",
            str(save_path),
        ]
    )
    assert code == 0
    assert "# SARIF Triage Report" in out
    assert save_path.exists()
    assert "SARIF Triage Report" in save_path.read_text(encoding="utf-8")


def test_terraform_mock(sample_terraform_path, temp_output_dir):
    save_path = temp_output_dir / "tf.md"
    code, out = _run(
        [
            "terraform",
            "review",
            str(sample_terraform_path),
            "--mock",
            "--save",
            str(save_path),
        ]
    )
    assert code == 0
    assert "# Terraform Security Review" in out
    assert save_path.exists()


def test_secrets_mock(sample_gitleaks_path, temp_output_dir):
    save_path = temp_output_dir / "secrets.md"
    code, out = _run(
        [
            "secrets",
            "triage",
            str(sample_gitleaks_path),
            "--mock",
            "--save",
            str(save_path),
        ]
    )
    assert code == 0
    assert "# Secret Scan Triage Report" in out
    assert "AKIAIOSFODNN7FAKE001" not in out
    assert save_path.exists()
    assert "AKIAIOSFODNN7FAKE001" not in save_path.read_text(encoding="utf-8")


def test_cve_mock_with_context(cve_context_path, temp_output_dir):
    save_path = temp_output_dir / "cve.md"
    code, out = _run(
        [
            "cve",
            "summarize",
            "CVE-2024-3094",
            "--context",
            str(cve_context_path),
            "--mock",
            "--save",
            str(save_path),
        ]
    )
    assert code == 0
    assert "# CVE Summary: CVE-2024-3094" in out
    assert save_path.exists()


def test_cve_mock_without_context(temp_output_dir):
    save_path = temp_output_dir / "cve2.md"
    code, out = _run(
        [
            "cve",
            "summarize",
            "CVE-2024-3094",
            "--mock",
            "--save",
            str(save_path),
        ]
    )
    assert code == 0
    assert "AI-assisted based on the CVE ID alone" in out


def test_missing_api_key_without_mock_returns_clean_error(sample_sarif_path, monkeypatch, tmp_path):
    """Without --mock and without an API key, the CLI should print a clean error."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    # Chdir into a temp dir so dotenv cannot pick up a developer's local .env.
    # We use pytest's tmp_path (not our custom temp_output_dir) because pytest
    # cleans up its tmp tree on a Windows-tolerant schedule.
    monkeypatch.chdir(tmp_path)
    code, out = _run(["sarif", "triage", str(sample_sarif_path)])
    assert code != 0
    assert "Error" in out
    assert "Traceback" not in out


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch):
    """Keep tests deterministic regardless of the developer's local env."""
    # Prevent any real API call by clearing the key — tests use --mock anyway.
    if not os.environ.get("KEEP_REAL_ANTHROPIC_KEY"):
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    yield


# Use sample_sarif_path / sample_gitleaks_path imported indirectly via conftest
# so type checkers don't complain about unused names.
__all__ = [
    "test_sarif_mock",
    "test_terraform_mock",
    "test_secrets_mock",
    "test_cve_mock_with_context",
    "test_cve_mock_without_context",
    "test_missing_api_key_without_mock_returns_clean_error",
]
_ = Path
