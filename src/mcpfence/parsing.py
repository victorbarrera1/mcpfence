"""Readers for the config formats that AI coding clients use.

Every client stores MCP servers a little differently. This module turns them all
into :class:`~mcpfence.models.McpServer` objects so the checks only deal with one shape.
"""

from __future__ import annotations

import json
import tomllib
from typing import Any

from mcpfence.models import McpServer, SourceFile


class ParseError(ValueError):
    """Raised when a config file cannot be read as JSON, JSONC or TOML."""


def strip_jsonc(text: str) -> str:
    """Remove ``//`` and ``/* */`` comments and trailing commas from JSONC text.

    VS Code and several other clients accept JSON with comments. Strings are left
    untouched, and line breaks inside block comments are kept so line numbers stay
    correct.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            chunk = text[i : n if end == -1 else end + 2]
            out.append("\n" * chunk.count("\n"))
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return _drop_trailing_commas("".join(out))


def _drop_trailing_commas(text: str) -> str:
    out: list[str] = []
    in_string = False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
        elif ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "]}":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def load_document(source: SourceFile) -> Any:
    """Parse a config file according to its extension."""
    try:
        if source.path.suffix == ".toml":
            return tomllib.loads(source.text)
        return json.loads(strip_jsonc(source.text))
    except (json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ParseError(f"{source.display}: {exc}") from exc


def _as_str_dict(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in value.items()}


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    if isinstance(value, str):
        return [value]
    return []


def server_from_entry(name: str, entry: dict, source: SourceFile) -> McpServer:
    """Normalise one server entry from any supported client format."""
    command = entry.get("command")
    args = _as_str_list(entry.get("args"))
    if isinstance(command, list):  # opencode: "command": ["npx", "-y", "pkg"]
        parts = [str(c) for c in command]
        command, args = (parts[0] if parts else None), parts[1:] + args
    url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")
    env = _as_str_dict(entry.get("env")) or _as_str_dict(entry.get("environment"))
    headers = _as_str_dict(entry.get("headers")) or _as_str_dict(entry.get("http_headers"))
    if entry.get("bearer_token"):  # Codex accepts a literal bearer token
        headers.setdefault("Authorization", f"Bearer {entry['bearer_token']}")
    transport = entry.get("type") or entry.get("transport")
    if transport is None:
        transport = "stdio" if command else ("http" if url else None)
    if source.path.suffix == ".toml":
        line = source.line_of(f"[mcp_servers.{name}]") or source.line_of(f'"{name}"')
    else:
        line = source.line_of(f'"{name}"')
    return McpServer(
        name=name,
        source=source,
        command=str(command) if command else None,
        args=args,
        env=env,
        url=str(url) if url else None,
        headers=headers,
        transport=str(transport) if transport else None,
        raw=entry,
        line=line,
    )


def _servers_in(mapping: Any, source: SourceFile) -> list[McpServer]:
    if not isinstance(mapping, dict):
        return []
    servers = []
    for name, entry in mapping.items():
        if isinstance(entry, dict):
            servers.append(server_from_entry(str(name), entry, source))
    return servers


def extract_servers(source: SourceFile, document: Any) -> list[McpServer]:
    """Find every MCP server defined in a parsed config document."""
    if not isinstance(document, dict):
        return []
    servers: list[McpServer] = []
    # Claude Code, Claude Desktop, Cursor, Windsurf, Gemini CLI, Roo, Kiro, Amazon Q
    servers += _servers_in(document.get("mcpServers"), source)
    # VS Code .vscode/mcp.json
    servers += _servers_in(document.get("servers"), source)
    # Codex config.toml
    servers += _servers_in(document.get("mcp_servers"), source)
    mcp = document.get("mcp")
    if isinstance(mcp, dict):
        if isinstance(mcp.get("servers"), dict):  # VS Code settings.json
            servers += _servers_in(mcp["servers"], source)
        else:  # opencode.json
            servers += _servers_in(mcp, source)
    # ~/.claude.json keeps per-project servers under "projects"
    projects = document.get("projects")
    if isinstance(projects, dict):
        for project in projects.values():
            if isinstance(project, dict):
                servers += _servers_in(project.get("mcpServers"), source)
    return servers
