import pytest

from helpers import FAKE_ANTHROPIC, FAKE_AWS, FAKE_GITHUB, one_server, source
from mcpfence.checks import secrets
from mcpfence.checks.mcp import check_secrets
from mcpfence.models import Severity


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (FAKE_ANTHROPIC, "Anthropic API key"),
        (FAKE_GITHUB, "GitHub token"),
        (FAKE_AWS, "AWS access key id"),
        ("postgres://app:s3cr3tPass@db.internal:5432/app", "database URL with password"),
    ],
)
def test_known_secret_formats(value, kind):
    assert secrets.known_secret(value) == kind


@pytest.mark.parametrize(
    "value",
    [
        "${GITHUB_TOKEN}",
        "${env:OPENAI_API_KEY}",
        "$API_KEY",
        "<your-api-key>",
        "YOUR_API_KEY_HERE",
        "postgres://app:${DB_PASSWORD}@db:5432/app",
        "disk-cache-directory-for-the-build",
        "sk-ant-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    ],
)
def test_placeholders_and_lookalikes_are_not_secrets(value):
    assert secrets.known_secret(value) is None
    assert not secrets.generic_secret("API_KEY", value)


def test_generic_secret_needs_a_secret_like_name_and_random_value():
    assert secrets.generic_secret("MY_SERVICE_TOKEN", "9f8e7d6c5b4a3f2e1d0c")
    assert not secrets.generic_secret("LOG_LEVEL", "9f8e7d6c5b4a3f2e1d0c")
    assert not secrets.generic_secret("TOKEN_URL", "https://auth.example.com/9f8e7d6c5b4a")
    assert not secrets.generic_secret("API_KEY", "true")
    assert not secrets.generic_secret("PASSWORD", "short1")


def test_redact_never_prints_the_full_value():
    shown = secrets.redact(FAKE_GITHUB)
    assert FAKE_GITHUB not in shown and shown.startswith("ghp_")


def test_env_secret_is_critical_with_line(tmp_path):
    server = one_server(
        tmp_path, {"command": "uvx", "args": ["x==1.0.0"], "env": {"K": FAKE_ANTHROPIC}}
    )
    (finding,) = check_secrets(server)
    assert finding.rule.id == "MCF001" and finding.level is Severity.CRITICAL
    assert FAKE_ANTHROPIC not in finding.message
    assert finding.line == 9


def test_user_scope_lowers_severity(tmp_path):
    server = one_server(tmp_path, {"command": "x", "env": {"K": FAKE_GITHUB}}, scope="user")
    (finding,) = check_secrets(server)
    assert finding.level is Severity.HIGH


def test_secret_in_header_and_args(tmp_path):
    server = one_server(
        tmp_path,
        {
            "command": "node",
            "args": ["server.js", "--api-key", FAKE_ANTHROPIC, f"--token={FAKE_GITHUB}"],
            "url": None,
        },
    )
    assert [f.rule.id for f in check_secrets(server)] == ["MCF001", "MCF001"]
    remote = one_server(
        tmp_path,
        {"url": "https://x.dev/mcp", "headers": {"Authorization": f"Bearer {FAKE_GITHUB}"}},
    )
    (finding,) = check_secrets(remote)
    assert "headers" in finding.message


def test_secret_in_url(tmp_path):
    server = one_server(tmp_path, {"url": "https://api.example.dev/mcp?api_key=a1b2c3d4e5f6g7h8"})
    (finding,) = check_secrets(server)
    assert finding.rule.id == "MCF005"
    assert check_secrets(one_server(tmp_path, {"url": "https://x.dev/mcp?key=${KEY}"})) == []


def test_bearer_with_env_reference_is_fine(tmp_path):
    src = source(tmp_path, "a.json", "{}")
    assert secrets.check_value("Authorization", "Bearer ${env:TOKEN}", "x", src, None) is None
