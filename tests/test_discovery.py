from pathlib import Path

import pytest

from mcpfence.discovery import classify, walk_home, walk_project


@pytest.mark.parametrize(
    ("rel", "expected"),
    [
        (".mcp.json", ("mcp", "Claude Code")),
        ("apps/web/.cursor/mcp.json", ("mcp", "Cursor")),
        (".vscode/mcp.json", ("mcp", "VS Code")),
        (".vscode/settings.json", ("vscode-settings", "VS Code")),
        (".claude/settings.local.json", ("claude-settings", "Claude Code")),
        (".codex/config.toml", ("codex", "Codex")),
        (".gemini/settings.json", ("gemini", "Gemini CLI")),
        ("mcp.json", ("mcp", "MCP")),
        ("AGENTS.md", ("instructions", "AGENTS.md")),
        ("packages/api/CLAUDE.md", ("instructions", "Claude Code")),
        (".cursor/rules/style.mdc", ("instructions", "Cursor")),
        (".claude/skills/deploy/SKILL.md", ("instructions", "Agent Skills")),
        (".claude/commands/release.md", ("instructions", "Claude Code")),
        (".github/copilot-instructions.md", ("instructions", "GitHub Copilot")),
    ],
)
def test_classify_known_files(rel, expected):
    assert classify(rel) == expected


@pytest.mark.parametrize("rel", ["src/data/mcp.json", "README.md", "package.json", "settings.json"])
def test_classify_ignores_unrelated_files(rel):
    assert classify(rel) is None


def test_walk_project_skips_vendor_dirs_and_excludes(tmp_path: Path):
    (tmp_path / ".mcp.json").write_text("{}")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "AGENTS.md").write_text("x")
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "AGENTS.md").write_text("x")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "CLAUDE.md").write_text("x")
    found = [s.display for s in walk_project(tmp_path, excludes=["examples/*"])]
    assert found == [".mcp.json", "docs/CLAUDE.md"]


def test_walk_project_accepts_a_single_file(tmp_path: Path):
    path = tmp_path / "my-servers.json"
    path.write_text('{"mcpServers": {}}')
    (source,) = list(walk_project(path))
    assert source.kind == "mcp"


def test_walk_home_reads_user_configs(tmp_path: Path):
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text("{}")
    found = list(walk_home(tmp_path))
    assert [(s.display, s.scope) for s in found] == [("~/.cursor/mcp.json", "user")]
