"""Core data types shared by every part of mcpfence."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {names})") from None

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Rule:
    """A check that mcpfence can report."""

    id: str
    name: str
    severity: Severity
    summary: str
    help: str
    category: str
    fix: str = ""


@dataclass
class SourceFile:
    """A file that was read during a scan.

    ``display`` is the path shown to users and written to reports; it is relative to
    the scan root when possible. ``scope`` is ``"project"`` for files that live in a
    repository and ``"user"`` for per-user client configs (``--include-home``).
    """

    path: Path
    display: str
    kind: str
    client: str
    text: str
    scope: str = "project"

    def line_of(self, needle: str, after: int | None = None) -> int | None:
        """Return the 1-based line of the first occurrence of ``needle``.

        When ``after`` is given the search starts on that line, which lets callers find
        a value inside a specific server block.
        """
        if not needle:
            return None
        lines = self.text.splitlines()
        start = (after - 1) if after else 0
        for index in range(max(start, 0), len(lines)):
            if needle in lines[index]:
                return index + 1
        if after:
            return self.line_of(needle)
        return None


@dataclass
class McpServer:
    """One MCP server entry, normalised across client config formats."""

    name: str
    source: SourceFile
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    transport: str | None = None
    raw: dict = field(default_factory=dict)
    line: int | None = None

    @property
    def is_remote(self) -> bool:
        return self.url is not None and self.command is None


@dataclass
class Finding:
    rule: Rule
    message: str
    path: str
    line: int | None = None
    snippet: str | None = None
    severity: Severity | None = None

    @property
    def level(self) -> Severity:
        return self.severity if self.severity is not None else self.rule.severity

    def sort_key(self) -> tuple:
        return (-int(self.level), self.path, self.line or 0, self.rule.id)
