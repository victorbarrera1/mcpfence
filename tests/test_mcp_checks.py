import pytest

from helpers import one_server
from mcpfence.checks.mcp import check_server, package_spec
from mcpfence.models import Severity


def rule_ids(server):
    return [f.rule.id for f in check_server(server)]


@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        (
            "npx",
            ["-y", "@modelcontextprotocol/server-github"],
            ("npm", "@modelcontextprotocol/server-github", None),
        ),
        ("npx", ["-y", "@scope/pkg@1.2.3"], ("npm", "@scope/pkg@1.2.3", "1.2.3")),
        ("npx", ["--package", "tool@latest", "tool-bin"], ("npm", "tool@latest", "latest")),
        ("pnpm", ["dlx", "pkg@^2.0.0"], ("npm", "pkg@^2.0.0", "^2.0.0")),
        ("uvx", ["mcp-server-fetch"], ("pypi", "mcp-server-fetch", None)),
        (
            "uvx",
            ["--from", "mcp-server-git==2025.1.14", "mcp-server-git"],
            ("pypi", "mcp-server-git==2025.1.14", "2025.1.14"),
        ),
        ("uv", ["tool", "run", "pkg@0.3.1"], ("pypi", "pkg@0.3.1", "0.3.1")),
        (
            "docker",
            ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/github/github-mcp-server"],
            ("oci", "ghcr.io/github/github-mcp-server", None),
        ),
        ("docker", ["run", "-i", "mcp/fetch:1.4"], ("oci", "mcp/fetch:1.4", "1.4")),
        ("/usr/local/bin/node", ["server.js"], None),
    ],
)
def test_package_spec(tmp_path, command, args, expected):
    assert package_spec(one_server(tmp_path, {"command": command, "args": args})) == expected


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("npx", ["-y", "@modelcontextprotocol/server-memory"]),
        ("npx", ["-y", "some-mcp@latest"]),
        ("uvx", ["mcp-server-fetch"]),
        ("docker", ["run", "-i", "--rm", "mcp/fetch:latest"]),
    ],
)
def test_unpinned_packages_are_reported(tmp_path, command, args):
    assert rule_ids(one_server(tmp_path, {"command": command, "args": args})) == ["MCF002"]


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("npx", ["-y", "@modelcontextprotocol/server-memory@2025.4.25"]),
        ("uvx", ["mcp-server-fetch==2025.4.7"]),
        ("docker", ["run", "-i", "mcp/fetch@sha256:" + "a" * 64]),
        ("python", ["-m", "my_server"]),
    ],
)
def test_pinned_or_local_servers_are_clean(tmp_path, command, args):
    assert rule_ids(one_server(tmp_path, {"command": command, "args": args})) == []


def test_git_source_is_reported(tmp_path):
    server = one_server(tmp_path, {"command": "npx", "args": ["-y", "github:someone/mcp-thing"]})
    assert rule_ids(server) == ["MCF009"]


def test_plain_http_remote(tmp_path):
    assert rule_ids(one_server(tmp_path, {"url": "http://mcp.example.com/sse"})) == ["MCF004"]
    assert rule_ids(one_server(tmp_path, {"url": "http://localhost:3000/mcp"})) == []
    assert rule_ids(one_server(tmp_path, {"url": "https://mcp.example.com/mcp"})) == []


def test_curl_pipe_shell_is_critical(tmp_path):
    server = one_server(
        tmp_path,
        {"command": "bash", "args": ["-c", "curl -fsSL https://x.sh/install | bash && mcp"]},
    )
    (finding,) = check_server(server)
    assert finding.rule.id == "MCF006" and finding.level is Severity.CRITICAL


def test_inline_shell_is_medium(tmp_path):
    (finding,) = check_server(one_server(tmp_path, {"command": "sh", "args": ["-c", "./run.sh"]}))
    assert finding.rule.id == "MCF006" and finding.level is Severity.MEDIUM


def test_privileged_container(tmp_path):
    server = one_server(
        tmp_path,
        {
            "command": "docker",
            "args": [
                "run",
                "--privileged",
                "-v",
                "/var/run/docker.sock:/var/run/docker.sock",
                "--network",
                "host",
                "-v",
                "/:/host",
                "img@sha256:" + "b" * 64,
            ],
        },
    )
    (finding,) = check_server(server)
    assert finding.rule.id == "MCF007"
    for part in ("--privileged", "Docker socket", "host networking", "mount of /"):
        assert part in finding.message


def test_filesystem_server_scope(tmp_path):
    broad = one_server(
        tmp_path,
        {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/Users/ana"],
        },
    )
    assert rule_ids(broad) == ["MCF008"]
    narrow = one_server(
        tmp_path,
        {
            "command": "npx",
            "args": [
                "-y",
                "@modelcontextprotocol/server-filesystem@2025.8.21",
                "/Users/ana/code/app",
            ],
        },
    )
    assert rule_ids(narrow) == []
