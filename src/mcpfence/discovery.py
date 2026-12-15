"""Find the agent and MCP config files that a scan should read.

Discovery only reads file names and contents. Nothing found here is ever executed.
"""

from __future__ import annotations

import fnmatch
import os
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePosixPath

from mcpfence.models import SourceFile

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "target",
    "vendor",
    ".gradle",
    ".idea",
    "site-packages",
}

MAX_FILE_BYTES = 2 * 1024 * 1024

# (path suffix, kind, client). The suffix is matched against the end of the
# file's path relative to the scan root, so nested projects are found too.
CONFIG_FILES: list[tuple[str, str, str]] = [
    (".mcp.json", "mcp", "Claude Code"),
    (".cursor/mcp.json", "mcp", "Cursor"),
    (".vscode/mcp.json", "mcp", "VS Code"),
    (".vscode/settings.json", "vscode-settings", "VS Code"),
    (".roo/mcp.json", "mcp", "Roo Code"),
    (".kiro/settings/mcp.json", "mcp", "Kiro"),
    (".amazonq/mcp.json", "mcp", "Amazon Q"),
    (".gemini/settings.json", "gemini", "Gemini CLI"),
    (".codex/config.toml", "codex", "Codex"),
    (".claude/settings.json", "claude-settings", "Claude Code"),
    (".claude/settings.local.json", "claude-settings", "Claude Code"),
    ("claude_desktop_config.json", "mcp", "Claude Desktop"),
    ("mcp_config.json", "mcp", "Windsurf"),
    ("opencode.json", "mcp", "opencode"),
    ("opencode.jsonc", "mcp", "opencode"),
    ("mcp.json", "mcp", "MCP"),
]

INSTRUCTION_NAMES = {
    "AGENTS.md": "AGENTS.md",
    "AGENT.md": "AGENTS.md",
    "CLAUDE.md": "Claude Code",
    "CLAUDE.local.md": "Claude Code",
    "GEMINI.md": "Gemini CLI",
    ".cursorrules": "Cursor",
    ".windsurfrules": "Windsurf",
    ".clinerules": "Cline",
    "copilot-instructions.md": "GitHub Copilot",
    "SKILL.md": "Agent Skills",
}

# Markdown files inside these directories are read by agents as instructions.
# Patterns are matched against "/" + the path relative to the scan root.
INSTRUCTION_DIRS: list[tuple[str, str]] = [
    ("*/.cursor/rules/*", "Cursor"),
    ("*/.claude/commands/*", "Claude Code"),
    ("*/.claude/agents/*", "Claude Code"),
    ("*/.claude/skills/*", "Agent Skills"),
    ("*/.windsurf/rules/*", "Windsurf"),
    ("*/.clinerules/*", "Cline"),
    ("*/.kiro/steering/*", "Kiro"),
    ("*/.github/instructions/*", "GitHub Copilot"),
    ("*/.github/prompts/*", "GitHub Copilot"),
    ("*/.roo/rules*/*", "Roo Code"),
]


def classify(rel: str) -> tuple[str, str] | None:
    """Return ``(kind, client)`` for a path relative to the scan root, or ``None``."""
    posix = rel.replace(os.sep, "/")
    name = PurePosixPath(posix).name
    padded = "/" + posix
    for suffix, kind, client in CONFIG_FILES:
        if padded.endswith("/" + suffix):
            if suffix == "mcp.json" and not _plain_mcp_json_allowed(posix):
                continue
            return kind, client
    if name in INSTRUCTION_NAMES:
        return "instructions", INSTRUCTION_NAMES[name]
    if name.endswith((".md", ".mdc", ".txt")):
        for pattern, client in INSTRUCTION_DIRS:
            if fnmatch.fnmatch(padded, pattern):
                return "instructions", client
    return None


def _plain_mcp_json_allowed(posix: str) -> bool:
    # A bare mcp.json counts at the root or in a dot-directory; elsewhere it is
    # too often an unrelated data file.
    parent = PurePosixPath(posix).parent
    return str(parent) == "." or parent.name.startswith(".")


def _read(path: Path, display: str, kind: str, client: str, scope: str) -> SourceFile | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return SourceFile(path=path, display=display, kind=kind, client=client, text=text, scope=scope)


def _excluded(rel: str, excludes: Iterable[str]) -> bool:
    posix = rel.replace(os.sep, "/")
    return any(
        fnmatch.fnmatch(posix, pattern) or fnmatch.fnmatch(posix + "/", pattern)
        for pattern in excludes
    )


def walk_project(root: Path, excludes: Iterable[str] = ()) -> Iterator[SourceFile]:
    """Yield every agent config and instruction file below ``root``."""
    excludes = list(excludes)
    if root.is_file():
        kind_client = classify(root.name) or guess_kind(root)
        if kind_client:
            source = _read(root, root.as_posix(), *kind_client, scope="project")
            if source:
                yield source
        return
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIRS
            and not _excluded(os.path.normpath(os.path.join(rel_dir, d)), excludes)
        )
        for filename in sorted(filenames):
            rel = os.path.normpath(os.path.join(rel_dir, filename))
            found = classify(rel)
            if not found or _excluded(rel, excludes):
                continue
            source = _read(Path(dirpath) / filename, rel.replace(os.sep, "/"), *found, "project")
            if source:
                yield source


def guess_kind(path: Path) -> tuple[str, str] | None:
    """Classify a file that the user named explicitly but that has an unusual name."""
    if path.suffix in {".md", ".mdc", ".txt"}:
        return "instructions", "Instructions"
    if path.suffix == ".toml":
        return "codex", "Codex"
    if path.suffix in {".json", ".jsonc"}:
        try:
            head = path.read_text(encoding="utf-8", errors="replace")[:MAX_FILE_BYTES]
        except OSError:
            return None
        if '"permissions"' in head or '"hooks"' in head:
            return "claude-settings", "Claude Code"
        return "mcp", "MCP"
    return None


def home_config_paths(home: Path | None = None) -> list[tuple[Path, str, str]]:
    """Per-user client config locations, for ``--include-home``."""
    home = home or Path.home()
    paths: list[tuple[Path, str, str]] = [
        (home / ".claude.json", "mcp", "Claude Code"),
        (home / ".claude" / "settings.json", "claude-settings", "Claude Code"),
        (home / ".cursor" / "mcp.json", "mcp", "Cursor"),
        (home / ".codex" / "config.toml", "codex", "Codex"),
        (home / ".gemini" / "settings.json", "gemini", "Gemini CLI"),
        (home / ".codeium" / "windsurf" / "mcp_config.json", "mcp", "Windsurf"),
        (home / ".aws" / "amazonq" / "mcp.json", "mcp", "Amazon Q"),
        (home / ".kiro" / "settings" / "mcp.json", "mcp", "Kiro"),
        (home / ".config" / "opencode" / "opencode.json", "mcp", "opencode"),
    ]
    if sys.platform == "darwin":
        support = home / "Library" / "Application Support"
        paths += [
            (support / "Claude" / "claude_desktop_config.json", "mcp", "Claude Desktop"),
            (support / "Code" / "User" / "mcp.json", "mcp", "VS Code"),
            (support / "Code" / "User" / "settings.json", "vscode-settings", "VS Code"),
        ]
    elif sys.platform == "win32":
        appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        paths += [
            (appdata / "Claude" / "claude_desktop_config.json", "mcp", "Claude Desktop"),
            (appdata / "Code" / "User" / "mcp.json", "mcp", "VS Code"),
            (appdata / "Code" / "User" / "settings.json", "vscode-settings", "VS Code"),
        ]
    else:
        config = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
        paths += [
            (config / "Claude" / "claude_desktop_config.json", "mcp", "Claude Desktop"),
            (config / "Code" / "User" / "mcp.json", "mcp", "VS Code"),
            (config / "Code" / "User" / "settings.json", "vscode-settings", "VS Code"),
        ]
    return paths


def walk_home(home: Path | None = None) -> Iterator[SourceFile]:
    home = home or Path.home()
    for path, kind, client in home_config_paths(home):
        if path.is_file():
            try:
                display = "~/" + path.relative_to(home).as_posix()
            except ValueError:
                display = path.as_posix()
            source = _read(path, display, kind, client, scope="user")
            if source:
                yield source
