"""Shared pytest fixtures."""

from __future__ import annotations

import json
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


@pytest.fixture
def sample_sarif_path() -> Path:
    return EXAMPLES / "sarif" / "sample.sarif"


@pytest.fixture
def sample_gitleaks_path() -> Path:
    return EXAMPLES / "secrets" / "gitleaks-sample.json"


@pytest.fixture
def sample_terraform_path() -> Path:
    return EXAMPLES / "terraform" / "main.tf"


@pytest.fixture
def cve_context_path() -> Path:
    return EXAMPLES / "cve" / "xz-context.txt"


@pytest.fixture
def temp_output_dir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as tmp:
        yield Path(tmp)


def minimal_sarif(*, runs: list[dict] | None = None) -> str:
    """Build a minimal SARIF JSON string for tests."""
    document = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": runs if runs is not None else [],
    }
    return json.dumps(document)


def minimal_gitleaks(entries: list[dict]) -> str:
    """Build a minimal Gitleaks JSON array string for tests."""
    return json.dumps(entries)


@pytest.fixture
def make_sarif():
    """Return a builder so individual tests can craft tailored SARIF documents."""
    return minimal_sarif


@pytest.fixture
def make_gitleaks():
    """Return a builder so individual tests can craft tailored Gitleaks inputs."""
    return minimal_gitleaks
