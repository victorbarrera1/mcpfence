"""Runs every static check over the files that discovery finds."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from mcpfence.checks import mcp, permissions
from mcpfence.checks.text import TextContext, check_text
from mcpfence.discovery import walk_home, walk_project
from mcpfence.models import Finding, McpServer, Severity, SourceFile
from mcpfence.parsing import ParseError, extract_servers, load_document


@dataclass
class ScanOptions:
    excludes: list[str] = field(default_factory=list)
    include_home: bool = False
    home: Path | None = None
    ignore_rules: set[str] = field(default_factory=set)
    min_severity: Severity = Severity.LOW


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files: list[SourceFile] = field(default_factory=list)
    servers: list[McpServer] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.level is severity)

    def worst(self) -> Severity | None:
        return max((f.level for f in self.findings), default=None)


def check_source(source: SourceFile, result: ScanResult) -> list[Finding]:
    if source.kind == "instructions":
        return check_text(source.text, TextContext(source.display, 1, "instructions"))
    try:
        document = load_document(source)
    except ParseError as exc:
        result.errors.append(f"could not parse {exc}")
        return []
    findings: list[Finding] = []
    servers = extract_servers(source, document)
    result.servers.extend(servers)
    for server in servers:
        findings.extend(mcp.check_server(server))
    findings.extend(permissions.check_document(source, document))
    return findings


def _dedupe(findings: Iterable[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    unique = []
    for finding in findings:
        key = (finding.rule.id, finding.path, finding.line, finding.message)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def scan(paths: Iterable[Path], options: ScanOptions | None = None) -> ScanResult:
    options = options or ScanOptions()
    result = ScanResult()
    sources: list[SourceFile] = []
    for path in paths:
        if not path.exists():
            result.errors.append(f"path not found: {path}")
            continue
        sources.extend(walk_project(path, options.excludes))
    if options.include_home:
        sources.extend(walk_home(options.home))
    seen_paths: set[Path] = set()
    findings: list[Finding] = []
    for source in sources:
        resolved = source.path.resolve()
        if resolved in seen_paths:
            continue
        seen_paths.add(resolved)
        result.files.append(source)
        findings.extend(check_source(source, result))
    result.findings = sorted(
        (
            f
            for f in _dedupe(findings)
            if f.rule.id not in options.ignore_rules and f.level >= options.min_severity
        ),
        key=Finding.sort_key,
    )
    return result
