"""Verify org agent pointer files and AGENTS.md required headings."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
COPILOT_MAX_BYTES = 1024
AGENTS_MAX_BYTES = 12 * 1024


def test_claude_and_gemini_pointers() -> None:
    for name in ("CLAUDE.md", "GEMINI.md"):
        text = (REPO_ROOT / name).read_text(encoding="utf-8").strip()
        assert text == "@AGENTS.md"


def test_copilot_instructions_is_short_agents_pointer() -> None:
    text = (REPO_ROOT / ".github" / "copilot-instructions.md").read_text(encoding="utf-8")
    assert len(text.encode("utf-8")) < COPILOT_MAX_BYTES
    assert "(../AGENTS.md)" in text
    assert "Do not add rules to this file." in text


def test_agents_md_size_and_required_headings() -> None:
    agents = REPO_ROOT / "AGENTS.md"
    assert agents.stat().st_size < AGENTS_MAX_BYTES
    text = agents.read_text(encoding="utf-8")
    assert "## Local Development Commands" in text
    assert "## Required Environment Variables" in text
