"""Detection of credentials written in plain text inside agent configs."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from mcpfence.models import Finding, Severity, SourceFile
from mcpfence.rules import rule

HARDCODED_SECRET = rule(
    "MCF001",
    "hardcoded-secret",
    Severity.CRITICAL,
    "A credential is written in plain text in an agent or MCP config.",
    "Move the value to an environment variable or your OS keychain and reference it "
    '(for example "${env:GITHUB_TOKEN}" in VS Code, "${GITHUB_TOKEN}" in Claude Code, or '
    "bearer_token_env_var in Codex). Then rotate the key: anything that was committed "
    "must be treated as leaked.",
    "secrets",
    fix="Read the value from an environment variable, then rotate the key.",
)

SECRET_IN_URL = rule(
    "MCF005",
    "secret-in-url",
    Severity.HIGH,
    "A remote MCP server URL carries a credential in its query string or user info.",
    "URLs end up in logs, shell history and proxy caches. Send the credential in an "
    "Authorization header that reads from an environment variable instead.",
    "secrets",
    fix="Send the credential in a header that reads an environment variable.",
)

# Formats that are specific enough to report with high confidence.
KNOWN_FORMATS: list[tuple[str, re.Pattern[str]]] = [
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    (
        "OpenAI API key",
        re.compile(
            r"\bsk-(?:proj-|svcacct-|admin-)?(?!ant-)(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}"
        ),
    ),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Stripe secret key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("Notion token", re.compile(r"\b(?:secret_|ntn_)[A-Za-z0-9]{30,}")),
    ("Linear API key", re.compile(r"\blin_api_[A-Za-z0-9]{30,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    (
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    (
        "database URL with password",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:/\s@]+:([^@\s]+)@"
        ),
    ),
]

BEARER = re.compile(r"^\s*(?:Bearer|Token|Basic)\s+(\S{16,})\s*$", re.IGNORECASE)

SECRET_NAME = re.compile(
    r"(?i)(api[_-]?key|apikey|access[_-]?key|secret|token|passw(or)?d|pwd|credential|"
    r"private[_-]?key|auth(orization)?|client[_-]?secret|session|cookie)"
)
NOT_SECRET_NAME = re.compile(r"(?i)(_url|_uri|_path|_file|_dir|_env_var|_id|_host|_port|_name)$")

URL_SECRET_PARAMS = re.compile(
    r"(?i)^(api[_-]?key|apikey|key|token|access[_-]?token|auth|secret|password|sig|signature)$"
)

PLACEHOLDER = re.compile(
    r"(?i)(\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]*\}\}|%[A-Z_]+%|<[^>]+>|\benv:|"
    r"your[_ -]|xxx|changeme|placeholder|example|redacted|\*\*\*|\.\.\.|replace[_ -]?me|"
    r"insert[_ -]|todo|dummy|fake|test[_-]?key)"
)


def is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    return bool(PLACEHOLDER.search(stripped))


def known_secret(value: str) -> str | None:
    """Return the kind of credential in ``value`` when it matches a known format."""
    for kind, pattern in KNOWN_FORMATS:
        match = pattern.search(value)
        if not match:
            continue
        if kind == "database URL with password" and is_placeholder(match.group(1)):
            continue
        if kind != "database URL with password" and is_placeholder(match.group(0)):
            continue
        return kind
    return None


def _looks_random(value: str) -> bool:
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    return len(value) >= 12 and has_digit and has_alpha and " " not in value.strip()


def generic_secret(key: str, value: str) -> bool:
    """A value stored under a credential-like name that does not look like a placeholder."""
    if not SECRET_NAME.search(key) or NOT_SECRET_NAME.search(key):
        return False
    if is_placeholder(value) or value.lower() in {"true", "false", "none", "null"}:
        return False
    bearer = BEARER.match(value)
    candidate = bearer.group(1) if bearer else value
    return _looks_random(candidate)


def redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def _severity(base: Severity, source: SourceFile) -> Severity:
    # Per-user configs are not committed, so the exposure is smaller, but the
    # secret is still sitting in plain text where any local process can read it.
    if source.scope == "user":
        return Severity(max(int(base) - 1, int(Severity.LOW)))
    return base


def check_value(
    key: str, value: str, where: str, source: SourceFile, line: int | None
) -> Finding | None:
    """Check a single key/value pair (an env var, a header, a CLI flag)."""
    kind = known_secret(value)
    if kind:
        return Finding(
            rule=HARDCODED_SECRET,
            message=f"{kind} hardcoded in {where} ({key} = {redact(value)})",
            path=source.display,
            line=source.line_of(value[:40], after=line) or line,
            severity=_severity(Severity.CRITICAL, source),
        )
    if generic_secret(key, value):
        return Finding(
            rule=HARDCODED_SECRET,
            message=f"possible credential hardcoded in {where} ({key} = {redact(value)})",
            path=source.display,
            line=source.line_of(value[:40], after=line) or line,
            severity=_severity(Severity.MEDIUM, source),
        )
    return None


def check_mapping(
    mapping: dict[str, str], where: str, source: SourceFile, line: int | None
) -> list[Finding]:
    findings = []
    for key, value in mapping.items():
        finding = check_value(key, value, where, source, line)
        if finding:
            findings.append(finding)
    return findings


def check_args(args: list[str], where: str, source: SourceFile, line: int | None) -> list[Finding]:
    """Look for credentials passed as command line arguments.

    Handles ``--api-key=VALUE``, ``--token VALUE`` and bare known-format tokens.
    """
    findings: list[Finding] = []
    previous = ""
    for arg in args:
        if "=" in arg and arg.startswith("-"):
            flag, value = arg.split("=", 1)
            finding = check_value(flag.lstrip("-"), value, where, source, line)
        elif previous.startswith("-") and "=" not in previous:
            finding = check_value(previous.lstrip("-"), arg, where, source, line)
        else:
            kind = known_secret(arg)
            finding = (
                Finding(
                    rule=HARDCODED_SECRET,
                    message=f"{kind} passed as a command argument in {where} ({redact(arg)})",
                    path=source.display,
                    line=source.line_of(arg[:40], after=line) or line,
                    severity=_severity(Severity.CRITICAL, source),
                )
                if kind
                else None
            )
        if finding:
            findings.append(finding)
        previous = arg
    return findings


def check_url(url: str, where: str, source: SourceFile, line: int | None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        parts = urlsplit(url)
    except ValueError:
        return findings
    if parts.password and not is_placeholder(parts.password):
        findings.append(
            Finding(
                rule=SECRET_IN_URL,
                message=f"password embedded in the URL of {where}",
                path=source.display,
                line=line,
            )
        )
    for key, value in parse_qsl(parts.query, keep_blank_values=False):
        if URL_SECRET_PARAMS.match(key) and not is_placeholder(value) and len(value) >= 8:
            findings.append(
                Finding(
                    rule=SECRET_IN_URL,
                    message=f"query parameter '{key}' in the URL of {where} carries a credential "
                    f"({redact(value)})",
                    path=source.display,
                    line=line,
                )
            )
        elif known_secret(value):
            findings.append(
                Finding(
                    rule=HARDCODED_SECRET,
                    message=f"{known_secret(value)} in the URL of {where} ({redact(value)})",
                    path=source.display,
                    line=line,
                    severity=_severity(Severity.CRITICAL, source),
                )
            )
    return findings
