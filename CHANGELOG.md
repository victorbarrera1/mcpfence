# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - Unreleased

### Added

- `mcpfence scan`: static scan of MCP configs for Claude Code, Claude Desktop, Cursor,
  VS Code, Codex, Gemini CLI, Windsurf, Roo Code, Kiro, Amazon Q and opencode, of agent
  permission files and of instruction files (AGENTS.md, CLAUDE.md, rules, skills).
- 26 rules in four families: MCP servers (MCF), agent permissions (CLA, CDX, GEM, VSC),
  hidden or injected instructions (INJ) and live tool changes (TOOL).
- Text, JSON and SARIF 2.1.0 output, with a short fix for every finding.
- `.mcpfence.toml` settings, `--ignore`, `--exclude`, `--fail-on`, `--min-severity` and inline
  `mcpfence-ignore` comments.
- `--include-home` to scan user-level configs.
- `mcpfence inspect`: opt-in check of the tools a stdio MCP server serves, with a lock file to
  detect tools that change after approval.
- GitHub Action, pre-commit hook and example projects.

[Unreleased]: https://github.com/victorbarrera1/mcpfence/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/victorbarrera1/mcpfence/releases/tag/v0.1.0
