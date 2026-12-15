"""Shared helpers for the test suite.

Fake credentials are assembled at runtime so that no realistic-looking secret is ever
committed to this repository.
"""

from __future__ import annotations

import json
from pathlib import Path

from mcpfence.models import McpServer, SourceFile
from mcpfence.parsing import extract_servers, load_document

FAKE_ANTHROPIC = "sk-" + "ant-" + "api03-" + "Zq8vR2mN4pL7wX1yB5cD9fG3hJ6kT0aE"
FAKE_GITHUB = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A"
FAKE_AWS = "AK" + "IA" + "QWERTYUIOPASDFGH"


def source(tmp_path: Path, name: str, text: str, kind: str = "mcp", scope: str = "project"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return SourceFile(path=path, display=name, kind=kind, client="test", text=text, scope=scope)


def servers_from(tmp_path: Path, config: dict, name: str = ".mcp.json", **kw) -> list[McpServer]:
    src = source(tmp_path, name, json.dumps(config, indent=2), **kw)
    return extract_servers(src, load_document(src))


def one_server(tmp_path: Path, entry: dict, **kw) -> McpServer:
    (server,) = servers_from(tmp_path, {"mcpServers": {"demo": entry}}, **kw)
    return server
