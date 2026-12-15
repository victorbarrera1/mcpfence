"""Output formats: human-readable text, JSON and SARIF 2.1.0."""

from __future__ import annotations

import json
import os
import textwrap
from collections import defaultdict

from mcpfence import __version__
from mcpfence.models import Finding, Severity
from mcpfence.rules import all_rules, rule_url
from mcpfence.scanner import ScanResult

REPO_URL = "https://github.com/victorbarrera1/mcpfence"

COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
BOLD, DIM, GREEN, RESET = "\033[1m", "\033[2m", "\033[32m", "\033[0m"


def use_color(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def _paint(text: str, code: str, color: bool) -> str:
    return f"{code}{text}{RESET}" if color else text


def _badge(severity: Severity, color: bool) -> str:
    label = str(severity).upper()
    if color and severity is Severity.CRITICAL:
        return _paint(f" {label} ", COLORS[severity], True) + " " * (9 - len(label) - 2)
    return _paint(f"{label:<9}", COLORS[severity], color)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def summary_line(result: ScanResult) -> str:
    parts = [f"{result.count(s)} {s}" for s in sorted(Severity, reverse=True) if result.count(s)]
    scope = f"{_plural(len(result.files), 'file')}, {_plural(len(result.servers), 'MCP server')}"
    if not result.findings:
        return f"no issues found in {scope}"
    return f"{_plural(len(result.findings), 'issue')} ({', '.join(parts)}) in {scope}"


def render_text(
    result: ScanResult, color: bool = False, hints: bool = True, summary: str | None = None
) -> str:
    out: list[str] = []
    by_path: dict[str, list[Finding]] = defaultdict(list)
    for finding in result.findings:
        by_path[finding.path].append(finding)
    ordered = sorted(by_path.items(), key=lambda kv: (-max(int(f.level) for f in kv[1]), kv[0]))
    for path, findings in ordered:
        out.append(_paint(path, BOLD, color))
        for finding in sorted(findings, key=lambda f: (f.line or 0, -int(f.level))):
            where = f"{finding.line}" if finding.line else "-"
            out.append(
                f"  {where:>4}  {_badge(finding.level, color)} "
                f"{_paint(finding.rule.id, DIM, color)}  {finding.message}"
            )
        out.append("")
    if hints and result.findings:
        out.append(_paint("How to fix", BOLD, color))
        for rule_id in dict.fromkeys(f.rule.id for f in result.findings):
            rule = next(f.rule for f in result.findings if f.rule.id == rule_id)
            wrapped = textwrap.wrap(rule.fix or rule.summary, width=88)
            out.append(f"  {_paint(rule_id, DIM, color)}  {wrapped[0]}")
            out.extend(f"          {line}" for line in wrapped[1:])
        out.append("")
    for error in result.errors:
        out.append(_paint(f"warning: {error}", COLORS[Severity.MEDIUM], color))
    mark = (
        _paint("✗", COLORS[Severity.HIGH], color) if result.findings else _paint("✓", GREEN, color)
    )
    out.append(f"{mark} {summary or summary_line(result)}")
    return "\n".join(out)


def finding_dict(finding: Finding) -> dict:
    return {
        "rule": finding.rule.id,
        "name": finding.rule.name,
        "severity": str(finding.level),
        "category": finding.rule.category,
        "message": finding.message,
        "path": finding.path,
        "line": finding.line,
        "help": finding.rule.help,
    }


def render_json(result: ScanResult) -> str:
    data = {
        "tool": "mcpfence",
        "version": __version__,
        "summary": {
            "total": len(result.findings),
            **{str(s): result.count(s) for s in sorted(Severity, reverse=True)},
            "files": len(result.files),
            "servers": len(result.servers),
        },
        "findings": [finding_dict(f) for f in result.findings],
        "files": [{"path": s.display, "kind": s.kind, "client": s.client} for s in result.files],
        "servers": [
            {"name": s.name, "path": s.source.display, "line": s.line, "transport": s.transport}
            for s in result.servers
        ],
        "errors": result.errors,
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def render_sarif(result: ScanResult) -> str:
    rules = all_rules()
    index = {rule.id: i for i, rule in enumerate(rules)}
    sarif_rules = [
        {
            "id": rule.id,
            "name": rule.name,
            "shortDescription": {"text": rule.summary},
            "fullDescription": {"text": rule.summary},
            "help": {"text": rule.help, "markdown": rule.help},
            "helpUri": rule_url(rule.id),
            "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
            "properties": {
                "tags": ["security", rule.category],
                "security-severity": SECURITY_SEVERITY[rule.severity],
                "precision": "high",
            },
        }
        for rule in rules
    ]
    results = []
    for finding in result.findings:
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": finding.path, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": finding.line or 1},
            }
        }
        results.append(
            {
                "ruleId": finding.rule.id,
                "ruleIndex": index[finding.rule.id],
                "level": SARIF_LEVEL[finding.level],
                "message": {"text": finding.message},
                "locations": [location],
                "properties": {"security-severity": SECURITY_SEVERITY[finding.level]},
                "partialFingerprints": {
                    "mcpfence/v1": f"{finding.rule.id}:{finding.path}:{finding.message}"
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcpfence",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": REPO_URL,
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
