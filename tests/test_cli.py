import json

import pytest

from helpers import FAKE_ANTHROPIC
from mcpfence.cli import main


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"x": {"command": "npx", "args": ["-y", "pkg"]}}})
    )
    return tmp_path


def test_default_command_scans_current_directory(project, capsys):
    assert main([]) == 0  # only a medium finding, default --fail-on is high
    assert "MCF002" in capsys.readouterr().out


def test_fail_on_controls_exit_code(project, capsys):
    assert main(["--fail-on", "medium"]) == 1
    assert main(["scan", ".", "--fail-on", "never"]) == 0


def test_critical_finding_fails_by_default(project):
    (project / ".cursor").mkdir()
    (project / ".cursor" / "mcp.json").write_text(
        json.dumps(
            {"mcpServers": {"y": {"url": "https://a.dev", "headers": {"X-Key": FAKE_ANTHROPIC}}}}
        )
    )
    assert main([str(project)]) == 1


def test_json_output_to_file(project, capsys):
    out = project / "report.json"
    assert main(["-f", "json", "-o", str(out)]) == 0
    assert json.loads(out.read_text())["summary"]["medium"] == 1
    assert "wrote json report" in capsys.readouterr().err


def test_sarif_output(project, capsys):
    main(["--format", "sarif"])
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"


def test_ignore_flag_and_config_file(project, capsys):
    assert main(["--ignore", "mcf002", "--fail-on", "medium"]) == 0
    (project / ".mcpfence.toml").write_text('ignore = ["MCF002"]\nfail-on = "medium"\n')
    assert main([]) == 0
    assert "no issues found" in capsys.readouterr().out


def test_bad_config_exits_2(project, capsys):
    (project / ".mcpfence.toml").write_text('ignroe = ["MCF002"]\n')
    assert main([]) == 2
    assert "unknown setting" in capsys.readouterr().err


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "MCF001" in out and "INJ001" in out


def test_rules_markdown(capsys):
    main(["rules", "--markdown"])
    out = capsys.readouterr().out
    assert out.startswith("# Rules") and "## CLA002" in out and "**Fix:**" in out


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "mcpfence" in capsys.readouterr().out
