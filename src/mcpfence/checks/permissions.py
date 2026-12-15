"""Checks for agent permission settings: what the agent may do without asking you."""

from __future__ import annotations

import re
from typing import Any

from mcpfence.checks import secrets
from mcpfence.models import Finding, Severity, SourceFile
from mcpfence.rules import rule

AUTO_ENABLE_PROJECT_SERVERS = rule(
    "CLA001",
    "auto-enable-project-mcp-servers",
    Severity.HIGH,
    "Claude Code starts every MCP server in .mcp.json without asking.",
    "With enableAllProjectMcpServers, a pull request that adds a server to .mcp.json "
    "gets code execution on the machine of everyone who opens the repo with Claude Code. "
    "Remove the setting and approve servers one by one (enabledMcpjsonServers).",
    "permissions",
    fix="Remove enableAllProjectMcpServers and approve servers one by one.",
)

BROAD_ALLOW = rule(
    "CLA002",
    "over-broad-allow-rule",
    Severity.HIGH,
    "A permission allow rule lets the agent run powerful commands without asking.",
    "Wildcards on interpreters (python, node, bash), network tools (curl, wget) or "
    "destructive commands (rm, git push) turn one prompt injection into code execution "
    "or data exfiltration. Allow exact commands such as Bash(npm run test) instead, "
    "and use ask rules for the rest.",
    "permissions",
    fix="Allow exact commands, like Bash(npm run test), and ask for the rest.",
)

BYPASS_MODE = rule(
    "CLA003",
    "permission-prompts-disabled",
    Severity.CRITICAL,
    "The agent is configured to skip all permission prompts.",
    "bypassPermissions (aka --dangerously-skip-permissions) lets the agent run any "
    "command and edit any file with no confirmation. Keep it for throwaway sandboxes and "
    "never commit it to a shared settings file.",
    "permissions",
    fix="Remove bypassPermissions from shared settings.",
)

RISKY_HOOK = rule(
    "CLA004",
    "risky-hook",
    Severity.HIGH,
    "A hook runs a command automatically that downloads code or sends data over the network.",
    "Hooks run on every matching event with your user's permissions and without a "
    "prompt. Review every hook in a repository before trusting it, and keep network "
    "calls out of them.",
    "execution",
    fix="Keep downloads and network calls out of hooks.",
)

MISSING_DENY = rule(
    "CLA005",
    "no-secret-deny-rules",
    Severity.LOW,
    "Broad allow rules are set but nothing denies access to secret files.",
    'Add deny rules such as "Read(./.env)", "Read(./.env.*)" and "Read(~/.ssh/**)" so '
    "an injected instruction cannot read credentials even when shell access is broad.",
    "permissions",
    fix='Add deny rules such as "Read(./.env)" and "Read(~/.ssh/**)".',
)

CODEX_UNSANDBOXED = rule(
    "CDX001",
    "codex-sandbox-disabled",
    Severity.HIGH,
    "Codex runs without its sandbox or without approvals.",
    'sandbox_mode = "danger-full-access" removes the filesystem and network sandbox, and '
    'approval_policy = "never" removes the confirmation step. Together they give the agent '
    'your full user account. Prefer "workspace-write" with "on-request".',
    "permissions",
    fix='Use sandbox_mode = "workspace-write" with approval_policy = "on-request".',
)

GEMINI_TRUSTED_SERVER = rule(
    "GEM001",
    "gemini-trusted-server",
    Severity.MEDIUM,
    "Gemini CLI skips confirmation for every tool of an MCP server.",
    '"trust": true bypasses all tool call confirmations for that server. Remove it, or '
    "use includeTools to trust only the read-only tools you need.",
    "permissions",
    fix='Remove "trust": true, or limit the server with includeTools.',
)

VSCODE_AUTO_APPROVE = rule(
    "VSC001",
    "vscode-tools-auto-approve",
    Severity.HIGH,
    "VS Code agent mode approves every tool call automatically.",
    "chat.tools.autoApprove runs terminal commands and MCP tools without confirmation in "
    "every workspace. Turn it off and approve tools per session or per workspace.",
    "permissions",
    fix="Turn chat.tools.autoApprove off.",
)

TOOL_RULE = re.compile(r"^\s*([A-Za-z_][\w*-]*)\s*(?:\((.*)\))?\s*$", re.DOTALL)

INTERPRETERS = {
    "python",
    "python3",
    "python2",
    "node",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
    "bash",
    "sh",
    "zsh",
    "fish",
    "dash",
    "pwsh",
    "powershell",
    "eval",
    "exec",
    "env",
    "xargs",
    "sudo",
    "su",
    "doas",
    "npx",
    "uvx",
    "bunx",
    "pnpx",
    "uv",
    "pipx",
    "docker",
    "podman",
    "osascript",
    "source",
    "make",
    "nohup",
    "timeout",
    "watch",
    "parallel",
}
NETWORK = {"curl", "wget", "nc", "ncat", "netcat", "scp", "sftp", "rsync", "ssh", "ftp", "telnet"}
DESTRUCTIVE = {"rm", "rmdir", "dd", "mkfs", "shred", "chmod", "chown", "truncate", "kill", "pkill"}
EXEC_VIA_FLAGS = {"find", "sed", "awk", "gawk", "git", "tar", "zip", "vim", "vi", "less", "man"}
RISKY_GIT = {"push", "reset", "clean", "filter-branch", "config", "remote"}

DOWNLOAD_EXEC = re.compile(
    r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node)\b", re.IGNORECASE
)
NETWORK_SEND = re.compile(
    r"\b(curl|wget)\b[^|;&]*(\s-d\b|\s--data|\s-F\b|\s--form|\s-T\b|\s--upload-file|"
    r"-X\s*(POST|PUT)|--post-(data|file))|\b(nc|ncat|netcat)\s+\S+\s+\d+",
    re.IGNORECASE,
)


def _finding(rule_, message, source: SourceFile, needle: str | None = None, severity=None):
    return Finding(
        rule=rule_,
        message=message,
        path=source.display,
        line=source.line_of(needle) if needle else None,
        severity=severity,
    )


def classify_allow(entry: str) -> tuple[Severity, str] | None:
    """Return ``(severity, reason)`` when a Claude Code allow rule is too broad."""
    match = TOOL_RULE.match(entry)
    if not match:
        return None
    tool, spec = match.group(1), match.group(2)
    if tool in {"WebFetch"} and (spec is None or spec.strip() in {"", "*"}):
        return Severity.MEDIUM, "fetch any URL, which is an easy exfiltration channel"
    if tool not in {"Bash", "PowerShell"}:
        return None
    if spec is None or spec.strip() in {"", "*", ":*", "**", "* *"}:
        return Severity.CRITICAL, "run any shell command"
    spec = spec.strip()
    wildcard = spec.endswith("*")
    words = spec.rstrip("*").rstrip(":").split()
    if not words or not wildcard:
        return None
    first = words[0].rsplit("/", 1)[-1]
    if first in INTERPRETERS:
        return Severity.HIGH, f"run arbitrary code through '{first}'"
    if first in NETWORK:
        return Severity.HIGH, f"send data anywhere with '{first}'"
    if first == "git" and len(words) > 1 and words[1] in RISKY_GIT:
        return Severity.MEDIUM, f"'git {words[1]}' without review"
    if first in DESTRUCTIVE:
        return Severity.MEDIUM, f"run '{first}' with any arguments"
    if first in EXEC_VIA_FLAGS and len(words) == 1:
        return Severity.MEDIUM, f"run '{first}' with any arguments, which can execute commands"
    return None


def _permissions(document: dict) -> dict:
    permissions = document.get("permissions")
    return permissions if isinstance(permissions, dict) else {}


def _str_list(value: Any) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


def check_claude_settings(source: SourceFile, document: Any) -> list[Finding]:
    if not isinstance(document, dict):
        return []
    findings: list[Finding] = []
    if document.get("enableAllProjectMcpServers") is True:
        findings.append(
            _finding(
                AUTO_ENABLE_PROJECT_SERVERS,
                "enableAllProjectMcpServers is true: any server added to .mcp.json starts "
                "without approval",
                source,
                '"enableAllProjectMcpServers"',
            )
        )
    permissions = _permissions(document)
    mode = permissions.get("defaultMode") or document.get("defaultMode")
    if mode == "bypassPermissions":
        findings.append(
            _finding(BYPASS_MODE, "defaultMode is bypassPermissions", source, '"bypassPermissions"')
        )
    if document.get("skipDangerousModePermissionPrompt") is True:
        findings.append(
            _finding(
                BYPASS_MODE,
                "skipDangerousModePermissionPrompt hides the warning for bypass mode",
                source,
                '"skipDangerousModePermissionPrompt"',
                severity=Severity.HIGH,
            )
        )
    broad = False
    for entry in _str_list(permissions.get("allow")):
        result = classify_allow(entry)
        if result:
            severity, reason = result
            broad = broad or severity >= Severity.HIGH
            findings.append(
                _finding(
                    BROAD_ALLOW,
                    f'allow rule "{entry}" lets the agent {reason} without asking',
                    source,
                    f'"{entry}"',
                    severity=severity,
                )
            )
    deny = " ".join(_str_list(permissions.get("deny")))
    if broad and ".env" not in deny and ".ssh" not in deny and "secret" not in deny.lower():
        findings.append(
            _finding(
                MISSING_DENY,
                "broad allow rules but no deny rule for .env, ~/.ssh or other secret files",
                source,
                '"allow"',
            )
        )
    findings += _check_hooks(source, document.get("hooks"))
    env = document.get("env")
    if isinstance(env, dict):
        findings += secrets.check_mapping(
            {str(k): str(v) for k, v in env.items()},
            "the env block",
            source,
            source.line_of('"env"'),
        )
    return findings


def _check_hooks(source: SourceFile, hooks: Any) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(hooks, dict):
        return findings
    for event, groups in hooks.items():
        for group in groups if isinstance(groups, list) else []:
            for hook in group.get("hooks", []) if isinstance(group, dict) else []:
                command = hook.get("command") if isinstance(hook, dict) else None
                if not isinstance(command, str):
                    continue
                needle = command[:50]
                if DOWNLOAD_EXEC.search(command):
                    findings.append(
                        _finding(
                            RISKY_HOOK,
                            f"{event} hook downloads and runs remote code: {command[:80]}",
                            source,
                            needle,
                            severity=Severity.CRITICAL,
                        )
                    )
                elif NETWORK_SEND.search(command):
                    findings.append(
                        _finding(
                            RISKY_HOOK,
                            f"{event} hook sends data over the network: {command[:80]}",
                            source,
                            needle,
                        )
                    )
    return findings


def check_codex(source: SourceFile, document: Any) -> list[Finding]:
    if not isinstance(document, dict):
        return []
    findings: list[Finding] = []
    scopes: list[tuple[str, dict]] = [("", document)]
    profiles = document.get("profiles")
    if isinstance(profiles, dict):
        scopes += [(f"profile '{n}' ", p) for n, p in profiles.items() if isinstance(p, dict)]
    for label, scope in scopes:
        sandbox = scope.get("sandbox_mode")
        approval = scope.get("approval_policy")
        if sandbox == "danger-full-access" and approval == "never":
            findings.append(
                _finding(
                    CODEX_UNSANDBOXED,
                    f"{label}runs with no sandbox and no approvals (full access to your account)",
                    source,
                    "danger-full-access",
                    severity=Severity.CRITICAL,
                )
            )
        elif sandbox == "danger-full-access":
            findings.append(
                _finding(
                    CODEX_UNSANDBOXED,
                    f'{label}sandbox_mode is "danger-full-access"',
                    source,
                    "danger-full-access",
                )
            )
        elif approval == "never" and sandbox != "read-only":
            findings.append(
                _finding(
                    CODEX_UNSANDBOXED,
                    f'{label}approval_policy is "never": commands run without confirmation',
                    source,
                    'approval_policy = "never"',
                    severity=Severity.MEDIUM,
                )
            )
    return findings


def check_gemini(source: SourceFile, document: Any) -> list[Finding]:
    findings: list[Finding] = []
    servers = document.get("mcpServers") if isinstance(document, dict) else None
    if not isinstance(servers, dict):
        return findings
    for name, entry in servers.items():
        if isinstance(entry, dict) and entry.get("trust") is True:
            findings.append(
                Finding(
                    rule=GEMINI_TRUSTED_SERVER,
                    message=f"server '{name}' has \"trust\": true, so its tools run without "
                    "confirmation",
                    path=source.display,
                    line=source.line_of('"trust"', after=source.line_of(f'"{name}"')),
                )
            )
    return findings


def check_vscode_settings(source: SourceFile, document: Any) -> list[Finding]:
    if not isinstance(document, dict):
        return []
    findings = []
    for key in ("chat.tools.autoApprove", "chat.tools.global.autoApprove"):
        if document.get(key) is True:
            findings.append(_finding(VSCODE_AUTO_APPROVE, f"{key} is true", source, f'"{key}"'))
    return findings


CHECKS_BY_KIND = {
    "claude-settings": check_claude_settings,
    "codex": check_codex,
    "gemini": check_gemini,
    "vscode-settings": check_vscode_settings,
}


def check_document(source: SourceFile, document: Any) -> list[Finding]:
    check = CHECKS_BY_KIND.get(source.kind)
    findings = check(source, document) if check else []
    # Claude Code also keeps permissions in ~/.claude.json, next to its MCP servers.
    if source.kind == "mcp" and source.path.name == ".claude.json":
        findings += check_claude_settings(source, document)
    return findings
