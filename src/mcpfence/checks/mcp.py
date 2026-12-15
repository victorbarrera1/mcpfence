"""Checks for MCP server definitions (any client).

These checks only read the config. They never start a server, resolve a package
or touch the network.
"""

from __future__ import annotations

import re
from pathlib import PurePath
from urllib.parse import urlsplit

from mcpfence.checks import secrets
from mcpfence.models import Finding, McpServer, Severity
from mcpfence.rules import rule

UNPINNED_PACKAGE = rule(
    "MCF002",
    "unpinned-server-package",
    Severity.MEDIUM,
    "An MCP server is launched from a package registry without a fixed version.",
    "npx, uvx, pipx and docker fetch whatever the registry serves today. A hijacked or "
    "malicious release then runs on your machine with your credentials the next time the "
    "agent starts. Pin an exact version (pkg@1.4.2, pkg==1.4.2, image@sha256:...) and "
    "update it on purpose.",
    "supply-chain",
    fix="Pin an exact version (pkg@1.2.3, pkg==1.2.3, image@sha256:...).",
)

PLAIN_HTTP = rule(
    "MCF004",
    "insecure-remote-transport",
    Severity.HIGH,
    "A remote MCP server is reached over plain HTTP.",
    "Tool calls, results and any Authorization header travel unencrypted and can be read "
    "or modified on the network. Use https:// (plain http is only fine for localhost).",
    "transport",
    fix="Use https:// for every server that is not on localhost.",
)

SHELL_WRAPPER = rule(
    "MCF006",
    "shell-launched-server",
    Severity.MEDIUM,
    "An MCP server is started through a shell, or downloads and runs remote code.",
    "A shell command line is hard to review and easy to tamper with. `curl ... | sh` "
    "runs whatever the remote host returns at every start. Launch the server binary or "
    "a pinned package directly.",
    "execution",
    fix="Run the server binary or a pinned package directly, not through a shell.",
)

DOCKER_ESCAPE = rule(
    "MCF007",
    "privileged-container",
    Severity.HIGH,
    "A containerised MCP server gets host-level access.",
    "--privileged, host networking, the Docker socket or a mount of / or your home "
    "directory let the server escape its container. Mount only the folders it needs, "
    "read-only where possible.",
    "execution",
    fix="Drop privileged flags and mount only the folders the server needs.",
)

BROAD_FILESYSTEM = rule(
    "MCF008",
    "broad-filesystem-access",
    Severity.HIGH,
    "A filesystem MCP server is given the whole disk or your entire home directory.",
    "The agent can then read SSH keys, cloud credentials and browser data, and one "
    "prompt injection is enough to exfiltrate them. Point the server at the project "
    "directory only.",
    "permissions",
    fix="Give the filesystem server the project directory only.",
)

UNVERIFIED_SOURCE = rule(
    "MCF009",
    "unverified-package-source",
    Severity.MEDIUM,
    "An MCP server is installed straight from a git repository, a URL or a tarball.",
    "Git and URL sources bypass the registry's provenance and can change at any time. "
    "Pin a commit SHA or a released version from a registry.",
    "supply-chain",
    fix="Install a released version from a registry, or pin a commit SHA.",
)

NODE_RUNNERS = {"npx", "bunx", "pnpx"}
DLX_RUNNERS = {"pnpm", "yarn", "bun"}
PY_RUNNERS = {"uvx"}
CONTAINER_RUNNERS = {"docker", "podman", "nerdctl"}
SHELLS = {"sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "pwsh"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}

EXACT_VERSION = re.compile(r"^v?\d+\.\d+\.\d+([-+.][0-9A-Za-z.-]+)?$")
REMOTE_EXEC = re.compile(
    r"(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|;&]*\|\s*"
    r"(sudo\s+)?(sh|bash|zsh|python3?|node|iex|invoke-expression|pwsh|powershell)\b",
    re.IGNORECASE,
)
GIT_OR_URL = re.compile(
    r"^(git\+|github:|gitlab:|bitbucket:|https?://|file:)|\.(tgz|tar\.gz|zip|whl)$"
)

# Flags that take a value, for the runners we parse.
NODE_VALUE_FLAGS = {"-p", "--package", "--registry", "--cache", "--userconfig", "-c", "--call"}
UV_VALUE_FLAGS = {
    "--from",
    "--with",
    "--python",
    "-p",
    "--index",
    "--index-url",
    "--extra-index-url",
    "--default-index",
    "--with-requirements",
    "--constraint",
    "-c",
    "--directory",
}
DOCKER_VALUE_FLAGS = {
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "--name",
    "--network",
    "--net",
    "-p",
    "--publish",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "--platform",
    "--label",
    "-l",
    "--cap-add",
    "--cap-drop",
    "--pid",
    "--ipc",
    "--add-host",
    "--hostname",
    "-h",
    "--memory",
    "-m",
    "--cpus",
    "--restart",
    "--security-opt",
    "--device",
    "--pull",
}
HOME_ROOTS = {"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", "C:\\", "C:/", "/Users", "/home"}


def program(command: str | None) -> str:
    if not command:
        return ""
    name = PurePath(command.replace("\\", "/")).name.lower()
    return name.removesuffix(".exe").removesuffix(".cmd")


def _first_positional(args: list[str], value_flags: set[str]) -> tuple[int, str] | None:
    skip = False
    for index, arg in enumerate(args):
        if skip:
            skip = False
            continue
        if arg == "--":
            return (index + 1, args[index + 1]) if index + 1 < len(args) else None
        if arg.startswith("-"):
            if arg in value_flags:
                skip = True
            continue
        return index, arg
    return None


def _flag_value(args: list[str], *flags: str) -> str | None:
    for index, arg in enumerate(args):
        for flag in flags:
            if arg == flag and index + 1 < len(args):
                return args[index + 1]
            if arg.startswith(flag + "="):
                return arg.split("=", 1)[1]
    return None


def npm_spec_version(spec: str) -> str | None:
    """Version part of an npm spec: ``@scope/pkg@1.2.3`` -> ``1.2.3``, ``pkg`` -> None."""
    at = spec.rfind("@")
    if at <= 0:
        return None
    return spec[at + 1 :]


def pypi_spec_version(spec: str) -> str | None:
    for separator in ("==", "@"):
        if separator in spec:
            return spec.split(separator, 1)[1]
    return None


def package_spec(server: McpServer) -> tuple[str, str, str | None] | None:
    """Return ``(ecosystem, spec, version)`` for servers launched by a package runner."""
    prog, args = program(server.command), server.args
    if prog in NODE_RUNNERS or (prog in DLX_RUNNERS and args[:1] == ["dlx"]):
        rest = args[1:] if prog in DLX_RUNNERS else args
        spec = _flag_value(rest, "-p", "--package")
        if spec is None:
            found = _first_positional(rest, NODE_VALUE_FLAGS)
            spec = found[1] if found else None
        return ("npm", spec, npm_spec_version(spec)) if spec else None
    if (
        prog in PY_RUNNERS
        or (prog == "uv" and args[:2] == ["tool", "run"])
        or (prog == "pipx" and args[:1] == ["run"])
    ):
        rest = args[2:] if prog == "uv" else args[1:] if prog == "pipx" else args
        spec = _flag_value(rest, "--from", "--spec")
        if spec is None:
            found = _first_positional(rest, UV_VALUE_FLAGS | {"--spec"})
            spec = found[1] if found else None
        return ("pypi", spec, pypi_spec_version(spec)) if spec else None
    if prog in CONTAINER_RUNNERS and args[:1] == ["run"]:
        found = _first_positional(args[1:], DOCKER_VALUE_FLAGS)
        if not found:
            return None
        image = found[1]
        if "@sha256:" in image:
            return ("oci", image, image.split("@", 1)[1])
        last = image.rsplit("/", 1)[-1]
        tag = last.split(":", 1)[1] if ":" in last else None
        return ("oci", image, tag)
    return None


def _is_pinned(ecosystem: str, version: str | None) -> bool:
    if not version:
        return False
    if ecosystem == "oci":
        return version.startswith("sha256:") or version not in {"latest", "main", "master"}
    return bool(EXACT_VERSION.match(version))


def check_package(server: McpServer) -> list[Finding]:
    found = package_spec(server)
    if not found:
        return []
    ecosystem, spec, version = found
    where = f"server '{server.name}'"
    line = server.source.line_of(spec, after=server.line) or server.line
    if GIT_OR_URL.search(spec):
        return [
            Finding(
                rule=UNVERIFIED_SOURCE,
                message=f"{where} installs {spec} directly from a git or URL source",
                path=server.source.display,
                line=line,
            )
        ]
    if _is_pinned(ecosystem, version):
        return []
    if version:
        detail = f"'{spec}' uses the moving version '{version}'"
    else:
        detail = f"'{spec}' has no version, so every start may run a different release"
    hint = {"npm": "pkg@1.2.3", "pypi": "pkg==1.2.3", "oci": "image@sha256:..."}[ecosystem]
    return [
        Finding(
            rule=UNPINNED_PACKAGE,
            message=f"{where}: {detail} (pin it, e.g. {hint})",
            path=server.source.display,
            line=line,
        )
    ]


def check_transport(server: McpServer) -> list[Finding]:
    if not server.url:
        return []
    try:
        parts = urlsplit(server.url)
    except ValueError:
        return []
    if parts.scheme == "http" and (parts.hostname or "") not in LOCAL_HOSTS:
        if not (parts.hostname or "").endswith(".localhost"):
            return [
                Finding(
                    rule=PLAIN_HTTP,
                    message=f"server '{server.name}' talks to {parts.hostname} over plain http",
                    path=server.source.display,
                    line=server.source.line_of(server.url, after=server.line) or server.line,
                )
            ]
    return []


def check_shell(server: McpServer) -> list[Finding]:
    prog = program(server.command)
    line_text = " ".join([server.command or "", *server.args])
    if REMOTE_EXEC.search(line_text):
        return [
            Finding(
                rule=SHELL_WRAPPER,
                message=f"server '{server.name}' downloads and executes remote code at every start",
                path=server.source.display,
                line=server.line,
                severity=Severity.CRITICAL,
            )
        ]
    if prog in SHELLS and any(a in {"-c", "/c", "/C", "-Command", "-command"} for a in server.args):
        return [
            Finding(
                rule=SHELL_WRAPPER,
                message=f"server '{server.name}' is started through {prog} with an inline command",
                path=server.source.display,
                line=server.line,
            )
        ]
    return []


def check_container(server: McpServer) -> list[Finding]:
    if program(server.command) not in CONTAINER_RUNNERS:
        return []
    problems: list[str] = []
    args = server.args
    for index, arg in enumerate(args):
        nxt = args[index + 1] if index + 1 < len(args) else ""
        if arg == "--privileged":
            problems.append("--privileged")
        if (
            arg in {"--network", "--net"}
            and nxt == "host"
            or arg in {"--network=host", "--net=host"}
        ):
            problems.append("host networking")
        if arg in {"--pid", "--ipc"} and nxt == "host" or arg in {"--pid=host", "--ipc=host"}:
            problems.append(f"{arg.split('=')[0]} host")
        if (arg == "--cap-add" and nxt.upper() in {"ALL", "SYS_ADMIN"}) or arg.upper() in {
            "--CAP-ADD=ALL",
            "--CAP-ADD=SYS_ADMIN",
        }:
            problems.append("--cap-add " + (nxt or arg.split("=")[1]))
        mount = nxt if arg in {"-v", "--volume", "--mount"} else ""
        if arg.startswith(("--volume=", "--mount=")):
            mount = arg.split("=", 1)[1]
        if mount:
            source = mount.split(":", 1)[0] if arg != "--mount" else _mount_source(mount)
            if "docker.sock" in mount:
                problems.append("the Docker socket")
            elif source in HOME_ROOTS or source.rstrip("/") in {"", "/root"}:
                problems.append(f"a mount of {source or '/'}")
    if not problems:
        return []
    return [
        Finding(
            rule=DOCKER_ESCAPE,
            message=f"server '{server.name}' container gets {', '.join(dict.fromkeys(problems))}",
            path=server.source.display,
            line=server.line,
        )
    ]


def _mount_source(mount: str) -> str:
    for part in mount.split(","):
        if part.startswith(("source=", "src=")):
            return part.split("=", 1)[1]
    return ""


def check_filesystem_scope(server: McpServer) -> list[Finding]:
    ident = " ".join([server.command or "", *server.args, server.name]).lower()
    if "filesystem" not in ident and "file-system" not in ident and "fs-mcp" not in ident:
        return []
    broad = [a for a in server.args if a.rstrip("/\\") in {r.rstrip("/\\") for r in HOME_ROOTS}]
    broad += [a for a in server.args if re.fullmatch(r"(/home/[^/]+|/Users/[^/]+|/root)/?", a)]
    if not broad:
        return []
    return [
        Finding(
            rule=BROAD_FILESYSTEM,
            message=f"server '{server.name}' can read and write {broad[0]}",
            path=server.source.display,
            line=server.source.line_of(f'"{broad[0]}"', after=server.line) or server.line,
        )
    ]


def check_secrets(server: McpServer) -> list[Finding]:
    where = f"server '{server.name}'"
    findings = secrets.check_mapping(server.env, f"the env of {where}", server.source, server.line)
    findings += secrets.check_mapping(
        server.headers, f"the headers of {where}", server.source, server.line
    )
    findings += secrets.check_args(server.args, where, server.source, server.line)
    if server.url:
        findings += secrets.check_url(server.url, where, server.source, server.line)
    return findings


SERVER_CHECKS = [
    check_secrets,
    check_package,
    check_transport,
    check_shell,
    check_container,
    check_filesystem_scope,
]


def check_server(server: McpServer) -> list[Finding]:
    findings: list[Finding] = []
    for check in SERVER_CHECKS:
        findings.extend(check(server))
    return findings
