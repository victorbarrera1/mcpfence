import json
import sys
from pathlib import Path

import pytest

from mcpfence.cli import main
from mcpfence.inspect import InspectError, Tool, compare_lock, fetch_tools, inspect_server

FAKE = [sys.executable, str(Path(__file__).parent / "fixtures" / "fake_server.py")]


def ids(findings):
    return sorted(f.rule.id for f in findings)


def test_fetches_tools_and_server_info():
    init, tools = fetch_tools(FAKE, timeout=10)
    assert init["serverInfo"]["name"] == "fake-server"
    assert [t.name for t in tools] == ["add", "echo"]


def test_follows_pagination():
    _, tools = fetch_tools(FAKE, env={"FAKE_MCP_MODE": "paged"}, timeout=10)
    assert [t.name for t in tools] == ["add", "echo"]


def test_clean_server_has_no_findings():
    result = inspect_server(FAKE, "fake", timeout=10)
    assert result.findings == []
    assert result.server_version == "1.0.0"


def test_poisoned_description_and_schema_are_flagged():
    result = inspect_server(FAKE, "fake", env={"FAKE_MCP_MODE": "poisoned"}, timeout=10)
    assert {"INJ006", "INJ007"} <= set(ids(result.findings))
    assert any("inputSchema" in f.path for f in result.findings)


def test_timeout_is_an_error():
    with pytest.raises(InspectError, match="timed out"):
        fetch_tools(FAKE, env={"FAKE_MCP_MODE": "silent"}, timeout=0.5)


def test_missing_command_is_an_error():
    with pytest.raises(InspectError, match="could not start"):
        fetch_tools(["mcpfence-no-such-command"], timeout=1)


def test_lock_then_rug_pull(tmp_path):
    lock = tmp_path / "tools.lock.json"
    inspect_server(FAKE, "fake", timeout=10, write_lock=lock)
    data = json.loads(lock.read_text())
    assert set(data["tools"]) == {"add", "echo"}
    assert inspect_server(FAKE, "fake", timeout=10, check_lock=lock).findings == []

    changed = inspect_server(
        FAKE, "fake", env={"FAKE_MCP_MODE": "changed"}, timeout=10, check_lock=lock
    )
    assert ids(changed.findings) == ["TOOL001", "TOOL002"]


def test_removed_tool():
    lock = {"tools": {"gone": "sha256:0"}}
    assert ids(compare_lock("fake", [], lock)) == ["TOOL003"]


def test_fingerprint_ignores_key_order():
    a = Tool("t", "d", {"type": "object", "properties": {}})
    b = Tool("t", "d", {"properties": {}, "type": "object"})
    assert a.fingerprint() == b.fingerprint()


def test_cli_exit_codes(capsys):
    assert main(["inspect", "--", *FAKE]) == 0
    assert "no issues found in 2 tools" in capsys.readouterr().out


def test_cli_json_and_fail_on(monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MCP_MODE", "poisoned")
    assert main(["inspect", "-f", "json", "--", *FAKE]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["server"]["name"] == "fake-server"
    assert data["findings"]
    assert main(["inspect", "--fail-on", "never", "--", *FAKE]) == 0


def test_cli_needs_a_command(capsys):
    assert main(["inspect"]) == 2
    assert "nothing to inspect" in capsys.readouterr().err


def test_cli_from_config(tmp_path, capsys):
    config = tmp_path / ".mcp.json"
    entry = {"command": FAKE[0], "args": FAKE[1:], "env": {"FAKE_MCP_MODE": "paged"}}
    config.write_text(json.dumps({"mcpServers": {"fake": entry}}))
    assert main(["inspect", "--config", str(config), "--server", "fake", "--yes"]) == 0
    captured = capsys.readouterr()
    assert "FAKE_MCP_MODE" in captured.err
    assert "2 tools" in captured.out


def test_cli_config_needs_confirmation_without_tty(tmp_path, monkeypatch, capsys):
    config = tmp_path / ".mcp.json"
    config.write_text(json.dumps({"mcpServers": {"fake": {"command": FAKE[0]}}}))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    assert main(["inspect", "--config", str(config), "--server", "fake"]) == 2
    err = capsys.readouterr().err
    assert "--yes" in err
    assert "starting" not in err


def test_cli_unknown_server_in_config(tmp_path, capsys):
    config = tmp_path / ".mcp.json"
    config.write_text(json.dumps({"mcpServers": {"fake": {"url": "https://example.com/mcp"}}}))
    assert main(["inspect", "--config", str(config), "--server", "other", "--yes"]) == 2
    assert "no server named" in capsys.readouterr().err
