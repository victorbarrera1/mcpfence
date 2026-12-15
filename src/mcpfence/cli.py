"""Command line interface.

mcpfence [scan] [PATH ...]     scan a project (default: current directory)
mcpfence rules                 list every rule
mcpfence inspect -- CMD ...    start one MCP server you name and check its tools (opt-in)
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

from mcpfence import __version__
from mcpfence.config import ConfigError, find_config, load_config
from mcpfence.discovery import guess_kind
from mcpfence.models import Severity, SourceFile
from mcpfence.parsing import ParseError, extract_servers, load_document
from mcpfence.report import finding_dict, render_json, render_sarif, render_text, use_color
from mcpfence.rules import all_rules, rule_url
from mcpfence.scanner import ScanOptions, ScanResult, scan

SUBCOMMANDS = {"scan", "rules", "inspect"}
SEVERITY_CHOICES = [str(s) for s in sorted(Severity, reverse=True)]


def _split(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for value in values or []:
        out.extend(v.strip() for v in value.split(",") if v.strip())
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcpfence",
        description="Static security linter for MCP servers and AI coding agent configs. "
        "It reads files only: no server is started and nothing is sent anywhere.",
    )
    parser.add_argument("--version", action="version", version=f"mcpfence {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="scan a project for risky agent configs (default)")
    scan_p.add_argument("paths", nargs="*", type=Path, help="files or directories (default: .)")
    scan_p.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    scan_p.add_argument("-o", "--output", type=Path, help="write the report to a file")
    scan_p.add_argument(
        "--fail-on",
        choices=[*SEVERITY_CHOICES, "never"],
        help="exit with 1 when a finding is at least this severe (default: high)",
    )
    scan_p.add_argument(
        "--min-severity",
        choices=SEVERITY_CHOICES,
        help="hide findings below this severity (default: low)",
    )
    scan_p.add_argument("--ignore", action="append", metavar="RULE", help="skip a rule id")
    scan_p.add_argument("--exclude", action="append", metavar="GLOB", help="skip matching paths")
    scan_p.add_argument(
        "--include-home",
        action="store_true",
        help="also scan your user-level configs (~/.claude.json, ~/.cursor/mcp.json, ...)",
    )
    scan_p.add_argument("--config", type=Path, help="settings file (default: .mcpfence.toml)")
    scan_p.add_argument("--no-color", action="store_true", help="disable colors")
    scan_p.add_argument("--no-hints", action="store_true", help="hide the 'How to fix' section")

    rules_p = sub.add_parser("rules", help="list every rule")
    rules_p.add_argument("--markdown", action="store_true", help="print docs/rules.md")

    insp = sub.add_parser(
        "inspect",
        help="start ONE stdio MCP server and check the tool descriptions it serves (opt-in)",
        description="Starts the command after -- (or one server from a config file, after you "
        "confirm), asks it for tools/list, stops it and checks every tool description and "
        "schema for hidden instructions. This runs code: only inspect servers you would run "
        "anyway, ideally in a sandbox.",
    )
    insp.add_argument("server_command", nargs=argparse.REMAINDER, help="-- COMMAND [ARGS ...]")
    insp.add_argument("--config", type=Path, help="config file that defines the server")
    insp.add_argument("--server", help="server name inside --config")
    insp.add_argument("--name", help="label used in the report (default: the command)")
    lock = insp.add_mutually_exclusive_group()
    lock.add_argument("--lock", type=Path, metavar="FILE", help="write a tool lock file")
    lock.add_argument("--check-lock", type=Path, metavar="FILE", help="compare against a lock file")
    insp.add_argument("--timeout", type=float, default=30, help="seconds per request")
    insp.add_argument("-f", "--format", choices=["text", "json"], default="text")
    insp.add_argument(
        "--fail-on",
        choices=[*SEVERITY_CHOICES, "never"],
        default="high",
        help="exit with 1 when a finding is at least this severe (default: high)",
    )
    insp.add_argument("-y", "--yes", action="store_true", help="do not ask before starting")
    insp.add_argument("--no-color", action="store_true", help="disable colors")
    return parser


def run_scan(args: argparse.Namespace) -> int:
    paths = args.paths or [Path(".")]
    try:
        config = load_config(args.config or find_config(paths))
    except ConfigError as exc:
        print(f"mcpfence: {exc}", file=sys.stderr)
        return 2
    try:
        min_severity = Severity.parse(args.min_severity or config.min_severity or "low")
        fail_on_name = args.fail_on or config.fail_on or "high"
        fail_on = None if fail_on_name == "never" else Severity.parse(fail_on_name)
    except ValueError as exc:
        print(f"mcpfence: {exc}", file=sys.stderr)
        return 2
    options = ScanOptions(
        excludes=config.exclude + _split(args.exclude),
        include_home=args.include_home,
        ignore_rules={r.upper() for r in config.ignore + _split(args.ignore)},
        min_severity=min_severity,
    )
    result = scan(paths, options)
    if args.format == "json":
        output = render_json(result)
    elif args.format == "sarif":
        output = render_sarif(result)
    else:
        color = not args.no_color and args.output is None and use_color(sys.stdout)
        output = render_text(result, color=color, hints=not args.no_hints)
    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")
        print(f"mcpfence: wrote {args.format} report to {args.output}", file=sys.stderr)
    else:
        print(output)
    if args.format != "text":
        for error in result.errors:
            print(f"mcpfence: warning: {error}", file=sys.stderr)
    worst = result.worst()
    return 1 if fail_on is not None and worst is not None and worst >= fail_on else 0


def run_rules(args: argparse.Namespace) -> int:
    rules = all_rules()
    if args.markdown:
        lines = [
            "# Rules",
            "",
            "Generated with `mcpfence rules --markdown`.",
            "",
            "| ID | Name | Severity | What it finds |",
            "|----|------|----------|---------------|",
        ]
        lines += [
            f"| [{r.id}](#{r.id.lower()}) | `{r.name}` | {r.severity} | {r.summary} |"
            for r in rules
        ]
        for r in rules:
            lines += [
                "",
                f"## {r.id}",
                "",
                f"**{r.name}** · default severity: {r.severity} · category: {r.category}",
                "",
                r.summary,
                "",
                r.help,
                "",
                f"**Fix:** {r.fix}",
            ]
        print("\n".join(lines))
        return 0
    width = max(len(r.name) for r in rules)
    id_width = max(len(r.id) for r in rules)
    for r in rules:
        print(f"{r.id:<{id_width}}  {str(r.severity):<8}  {r.name:<{width}}  {r.summary}")
    print(f"\nDetails: {rule_url('').rstrip('#')}")
    return 0


def _server_from_config(path: Path, name: str) -> tuple[list[str], dict[str, str]]:
    kind = guess_kind(path) or ("mcp", "generic")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    source = SourceFile(path=path, display=str(path), kind=kind[0], client=kind[1], text=text)
    try:
        servers = extract_servers(source, load_document(source))
    except ParseError as exc:
        raise ValueError(str(exc)) from exc
    names = [s.name for s in servers]
    match = next((s for s in servers if s.name == name), None)
    if match is None:
        raise ValueError(
            f"no server named {name!r} in {path} (found: {', '.join(names) or 'none'})"
        )
    if match.is_remote or not match.command:
        raise ValueError(f"{name!r} is a remote server; inspect only starts local stdio servers")
    return [match.command, *match.args], match.env


def run_inspect(args: argparse.Namespace) -> int:
    from mcpfence.inspect import InspectError, inspect_server

    command = list(args.server_command)
    if command and command[0] == "--":
        command = command[1:]
    env: dict[str, str] = {}
    try:
        if args.config or args.server:
            if not (args.config and args.server) or command:
                raise ValueError("use either -- COMMAND ... or both --config and --server")
            command, env = _server_from_config(args.config, args.server)
        elif not command:
            raise ValueError("nothing to inspect: pass -- COMMAND [ARGS ...]")
    except ValueError as exc:
        print(f"mcpfence: {exc}", file=sys.stderr)
        return 2

    printable = shlex.join(command)
    label = args.name or (args.server if args.server else printable)
    needs_ok = bool(args.config) and not args.yes
    verb = "server command:" if needs_ok else "starting"
    print(f"mcpfence: {verb} {printable}", file=sys.stderr)
    if env:
        print(f"mcpfence: with env vars {', '.join(sorted(env))}", file=sys.stderr)
    if needs_ok:
        if not sys.stdin.isatty():
            print(
                "mcpfence: refusing to start a server from a config without --yes", file=sys.stderr
            )
            return 2
        answer = input("Run this command now? [y/N] ").strip().lower()
        if answer not in {"y", "yes"}:
            print("mcpfence: cancelled", file=sys.stderr)
            return 2
        print(f"mcpfence: starting {printable}", file=sys.stderr)

    try:
        result = inspect_server(
            command,
            label,
            env=env,
            timeout=args.timeout,
            write_lock=args.lock,
            check_lock=args.check_lock,
        )
    except InspectError as exc:
        print(f"mcpfence: {exc}", file=sys.stderr)
        return 2

    server = " ".join(p for p in (result.server_name, result.server_version) if p) or label
    if args.format == "json":
        print(
            json.dumps(
                {
                    "tool": "mcpfence",
                    "version": __version__,
                    "server": {
                        "label": label,
                        "name": result.server_name,
                        "version": result.server_version,
                    },
                    "tools": [
                        {"name": t.name, "fingerprint": t.fingerprint()} for t in result.tools
                    ],
                    "findings": [finding_dict(f) for f in result.findings],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        tools = f"{len(result.tools)} tool{'' if len(result.tools) == 1 else 's'}"
        count = len(result.findings)
        summary = (
            f"{count} issue{'' if count == 1 else 's'} in {tools} from {server}"
            if count
            else f"no issues found in {tools} from {server}"
        )
        color = use_color(sys.stdout) and not args.no_color
        print(render_text(ScanResult(findings=result.findings), color=color, summary=summary))
    if args.lock:
        print(f"mcpfence: wrote lock file {args.lock}", file=sys.stderr)
    worst = max((f.level for f in result.findings), default=None)
    if args.fail_on == "never" or worst is None:
        return 0
    return 1 if worst >= Severity.parse(args.fail_on) else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in SUBCOMMANDS and argv[0] not in {"-h", "--help", "--version"}):
        argv.insert(0, "scan")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return run_rules(args)
    if args.command == "inspect":
        return run_inspect(args)
    return run_scan(args)
