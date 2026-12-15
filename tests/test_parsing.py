import json

import pytest

from mcpfence.models import SourceFile
from mcpfence.parsing import ParseError, extract_servers, load_document, strip_jsonc


def make_source(tmp_path, name, text, kind="mcp"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return SourceFile(path=path, display=name, kind=kind, client="test", text=text)


def test_strip_jsonc_removes_comments_and_trailing_commas():
    text = '{\n  // line comment\n  "a": "http://x//y", /* block\n comment */ "b": [1, 2,],\n}'
    cleaned = strip_jsonc(text)
    assert json.loads(cleaned) == {"a": "http://x//y", "b": [1, 2]}
    assert cleaned.count("\n") == text.count("\n")


def test_strip_jsonc_keeps_escaped_quotes():
    text = '{"a": "say \\"hi\\" // not a comment",}'
    assert json.loads(strip_jsonc(text)) == {"a": 'say "hi" // not a comment'}


def test_load_document_reports_bad_json(tmp_path):
    source = make_source(tmp_path, ".mcp.json", "{ nope")
    with pytest.raises(ParseError):
        load_document(source)


def test_claude_style_servers(tmp_path):
    text = json.dumps(
        {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"],
                    "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
                },
                "remote": {"type": "http", "url": "https://example.com/mcp"},
            }
        },
        indent=2,
    )
    source = make_source(tmp_path, ".mcp.json", text)
    servers = extract_servers(source, load_document(source))
    assert [s.name for s in servers] == ["github", "remote"]
    github, remote = servers
    assert github.command == "npx" and github.transport == "stdio"
    assert github.env == {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}
    assert github.line == 3
    assert remote.is_remote and remote.transport == "http"


def test_vscode_servers_with_comments(tmp_path):
    text = (
        '{\n  // VS Code format\n  "servers": {\n'
        '    "fs": {"type": "stdio", "command": "uvx",}\n  },\n}'
    )
    source = make_source(tmp_path, ".vscode/mcp.json", text)
    (server,) = extract_servers(source, load_document(source))
    assert server.name == "fs" and server.command == "uvx" and server.line == 4


def test_codex_toml_servers(tmp_path):
    text = (
        'approval_policy = "on-request"\n\n'
        "[mcp_servers.docs]\n"
        'command = "npx"\nargs = ["-y", "docs-mcp@1.2.3"]\n\n'
        "[mcp_servers.api]\n"
        'url = "https://api.example.com/mcp"\nbearer_token = "abc"\n'
    )
    source = make_source(tmp_path, ".codex/config.toml", text, kind="codex")
    docs, api = extract_servers(source, load_document(source))
    assert docs.line == 3 and docs.args == ["-y", "docs-mcp@1.2.3"]
    assert api.headers == {"Authorization": "Bearer abc"}
    assert api.line == 7


def test_opencode_command_list(tmp_path):
    text = json.dumps({"mcp": {"x": {"type": "local", "command": ["npx", "-y", "pkg"]}}})
    source = make_source(tmp_path, "opencode.json", text)
    (server,) = extract_servers(source, load_document(source))
    assert server.command == "npx" and server.args == ["-y", "pkg"]


def test_claude_json_project_servers(tmp_path):
    text = json.dumps(
        {"projects": {"/home/me/app": {"mcpServers": {"db": {"command": "uvx", "args": []}}}}}
    )
    source = make_source(tmp_path, ".claude.json", text)
    (server,) = extract_servers(source, load_document(source))
    assert server.name == "db"
