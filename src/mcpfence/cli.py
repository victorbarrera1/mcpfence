"""Command line interface.

mcpfence [scan] [PATH ...]     scan a project (default: current directory)
mcpfence rules                 list every rule
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mcpfence import __version__
from mcpfence.config import ConfigError, find_config, load_config
from mcpfence.models import Severity
from mcpfence.report import render_json, render_sarif, render_text, use_color
from mcpfence.rules import all_rules, rule_url
from mcpfence.scanner import ScanOptions, scan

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
    for r in rules:
        print(f"{r.id}  {str(r.severity):<8}  {r.name:<{width}}  {r.summary}")
    print(f"\nDetails: {rule_url('').rstrip('#')}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in SUBCOMMANDS and argv[0] not in {"-h", "--help", "--version"}):
        argv.insert(0, "scan")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return run_rules(args)
    return run_scan(args)
