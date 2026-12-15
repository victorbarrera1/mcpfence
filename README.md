# mcpfence

**Lint your AI agent setup before it bites you.**

mcpfence scans the MCP server configs, permission files and instruction files that AI coding
agents read (Claude Code, Cursor, VS Code, Codex, Gemini CLI, Windsurf and more) and flags the
risky ones: hardcoded keys, unpinned servers, `curl | sh`, disabled sandboxes, allow-everything
permissions and instructions hidden in invisible Unicode. It only reads files. It never starts
a server and never sends anything over the network.

[![tests](https://github.com/victorbarrera1/mcpfence/actions/workflows/tests.yml/badge.svg)](https://github.com/victorbarrera1/mcpfence/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)
![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-orange.svg)

![demo](docs/demo.gif)

```bash
uvx --from git+https://github.com/victorbarrera1/mcpfence mcpfence .
```

Or install it: `pipx install git+https://github.com/victorbarrera1/mcpfence`. Python 3.11+,
zero runtime dependencies.

## Why

Every repository now ships agent config next to its code: `.mcp.json`, `.cursor/mcp.json`,
`.claude/settings.json`, `.codex/config.toml`, `AGENTS.md`, `CLAUDE.md`, rules and skills.
Agents trust these files and act on them, and so does anyone who clones the repo.

- An [UpGuard study](https://www.upguard.com/labs/research/yolo-mode-hidden-risks-in-claude-code-permissions)
  of 18,470 public Claude Code settings files found 22% allowing `rm`, 21% allowing `curl`,
  20% allowing `git push`, and only 1.1% with any deny rule.
- [Invisible Unicode in rules files](https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
  can hide instructions that the agent reads and the reviewer never sees.
- [Trail of Bits](https://blog.trailofbits.com/2025/04/30/insecure-credential-storage-plagues-mcp/)
  showed how often MCP setups keep API keys in plain text.
- Some MCP scanners [run the servers they are checking](https://dev.to/pachilo/execute-first-ask-never-a-vulnerability-in-snyk-agent-scan-4plc)
  or send tool descriptions to a remote API. Scanning an untrusted repo should not execute it.

mcpfence is the boring, safe first line: a static linter you can run on any checkout, in CI
and in a pre-commit hook, that reads every agent's format and reports in SARIF.

## What it checks

| Family | Examples |
|--------|----------|
| **MCP servers** | plain-text keys in `env`, headers, args or URLs · `npx`/`uvx`/`docker` without a pinned version · plain `http://` remotes · servers started through a shell or `curl \| sh` · `--privileged` and Docker socket mounts · a filesystem server on `/` or `~` · installs from git URLs |
| **Agent permissions** | Claude Code `bypassPermissions`, `enableAllProjectMcpServers`, `Bash(curl:*)`-style allow rules, hooks that download code, no deny rules for secrets · Codex `danger-full-access` / `approval_policy = "never"` · Gemini `trust: true` · VS Code `chat.tools.autoApprove` |
| **Instruction files** | invisible Unicode tag characters (decoded for you) · bidi and zero-width characters · variation-selector smuggling · instructions hidden in HTML comments · "ignore previous instructions" · requests to read `~/.ssh`, `~/.aws` and friends |
| **Live tools** (opt-in) | `mcpfence inspect` checks the tool descriptions a server actually serves, and a lock file catches tools that change after you approved them (rug pulls) |

All 26 rules, with fixes: [docs/rules.md](docs/rules.md) or `mcpfence rules`.

### Files it understands

`.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/settings.json`,
`.claude/settings.json`, `.claude/settings.local.json`, `.codex/config.toml`,
`.gemini/settings.json`, `.roo/mcp.json`, `.kiro/settings/mcp.json`, `.amazonq/mcp.json`,
`mcp_config.json` (Windsurf), `opencode.json`, `claude_desktop_config.json`, plus `AGENTS.md`,
`CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`,
`copilot-instructions.md`, `SKILL.md`, Cursor rules and Claude commands. `--include-home` also reads your user-level configs (`~/.claude.json`,
`~/.cursor/mcp.json`, `~/.codex/config.toml`, ...).

## Usage

```bash
mcpfence                          # scan the current directory
mcpfence path/to/repo other/repo  # scan several paths
mcpfence --include-home           # add your own user-level configs
mcpfence -f json                  # machine-readable output
mcpfence -f sarif -o mcpfence.sarif
mcpfence --fail-on medium         # stricter exit code (default: high)
mcpfence --ignore MCF002          # skip a rule
mcpfence rules                    # list every rule
```

Exit codes: `0` nothing at or above `--fail-on`, `1` findings, `2` usage or config error.

Silence one line by adding `mcpfence-ignore` on it or on the line above. Project settings go
in `.mcpfence.toml`:

```toml
ignore = ["CLA005"]
exclude = ["examples/**"]
fail-on = "medium"
min-severity = "low"
```

### GitHub Action

```yaml
- uses: actions/checkout@v5
- uses: victorbarrera1/mcpfence@v0.1.0
  with:
    fail-on: high
    sarif-file: mcpfence.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: mcpfence.sarif
```

Findings then show up in the Security tab and as annotations on pull requests.

### pre-commit

```yaml
repos:
  - repo: https://github.com/victorbarrera1/mcpfence
    rev: v0.1.0
    hooks:
      - id: mcpfence
```

### Inspecting a live server (opt-in)

`scan` never runs anything. `inspect` is the one command that does: it starts exactly the
server you name, asks for its tool list over stdio, stops it, and checks every tool
description and input schema for hidden instructions.

```bash
mcpfence inspect -- npx -y @modelcontextprotocol/server-memory
mcpfence inspect --config .mcp.json --server github      # asks before running
mcpfence inspect --lock tools.lock.json -- uvx mcp-server-fetch
mcpfence inspect --check-lock tools.lock.json -- uvx mcp-server-fetch   # in CI
```

Only inspect servers you would run anyway, ideally in a container or VM.

## Tested on real projects

- `inspect` on 7 official reference servers (everything, filesystem, memory,
  sequential-thinking, fetch, git, time): 55 tools, no findings.
- `scan` on 11 public repositories that ship agent configs, among them the MCP SDKs and
  reference servers, Codex, Gemini CLI, Claude Code, Cline, Continue, Context7 and the GitHub
  and Playwright MCP servers: 156 files, one real finding (an unpinned `mcp-remote` in a test
  config) and one false positive, now fixed (a prompt-injection phrase quoted as an example
  is reported as low).

## How it compares

| | mcpfence | runtime MCP scanners |
|-|----------|----------------------|
| Runs the servers it checks | never (`inspect` only on request) | usually |
| Sends data to a remote API | never | often |
| Agent permission files | Claude Code, Codex, Gemini, VS Code | rarely |
| Hidden Unicode in instruction files | yes, decoded | some |
| SARIF, Action, pre-commit | yes | varies |
| Runtime dependencies | none | many |

Runtime scanners see things a static linter cannot, such as a server that behaves badly only
when called. Use both: mcpfence on every commit, a runtime scanner in a sandbox.

## Roadmap

- PyPI release (`pipx install mcpfence`)
- Windows CI
- More clients as their config formats settle
- `inspect` over Streamable HTTP
- Suggested least-privilege permission rules

## Contributing

Bug reports, false positives and new rules are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
To report a vulnerability in mcpfence itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Víctor Barrera
