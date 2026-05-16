"""Tests for the output helpers."""

from __future__ import annotations

from secai.output import format_markdown, save_output


def test_format_markdown_adds_title():
    rendered = format_markdown("Demo Title", "body text")
    assert rendered.startswith("# Demo Title\n")
    assert "body text" in rendered


def test_format_markdown_preserves_existing_heading():
    rendered = format_markdown("# Already Heading", "body")
    assert rendered.startswith("# Already Heading\n")


def test_save_output_writes_file(tmp_path):
    target = tmp_path / "out.md"
    save_output("hello world", str(target))
    assert target.read_text(encoding="utf-8") == "hello world"


def test_save_output_creates_parent_directories(tmp_path):
    target = tmp_path / "nested" / "deep" / "out.md"
    save_output("content", str(target))
    assert target.exists()
    assert target.read_text(encoding="utf-8") == "content"
