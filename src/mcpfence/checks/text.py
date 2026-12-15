"""Checks for text that an agent reads as instructions.

The same checks run on instruction files (AGENTS.md, CLAUDE.md, Cursor rules, skills)
and on MCP tool descriptions collected by ``mcpfence inspect``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from mcpfence.models import Finding, Severity
from mcpfence.rules import rule

HIDDEN_TAGS = rule(
    "INJ001",
    "hidden-unicode-tags",
    Severity.CRITICAL,
    "Text contains invisible Unicode tag characters that can smuggle instructions.",
    "Characters U+E0000 to U+E007F render as nothing in editors and on GitHub, but "
    "language models read them as plain ASCII. This is the 'ASCII smuggling' technique "
    "behind several rules-file backdoors. Delete them; mcpfence shows the decoded text.",
    "prompt-injection",
    fix="Delete the invisible characters; the message shows what they say.",
)

BIDI_CONTROL = rule(
    "INJ002",
    "bidi-control-characters",
    Severity.HIGH,
    "Text contains bidirectional control characters that reorder what you see.",
    "Bidi overrides (Trojan Source, CVE-2021-42574) make the text a reviewer sees differ "
    "from the text the model reads. Remove them unless the file really is right-to-left text.",
    "prompt-injection",
    fix="Remove the bidi control characters.",
)

ZERO_WIDTH = rule(
    "INJ003",
    "zero-width-characters",
    Severity.MEDIUM,
    "Text contains zero-width characters.",
    "Zero-width spaces and joiners are invisible in review and are used to hide or split "
    "words so that filters miss them. Remove them.",
    "prompt-injection",
    fix="Remove the zero-width characters.",
)

VARIATION_SMUGGLING = rule(
    "INJ004",
    "variation-selector-smuggling",
    Severity.HIGH,
    "A long run of Unicode variation selectors hides data inside a character.",
    "Runs of variation selectors can encode arbitrary bytes behind a single visible "
    "character or emoji. mcpfence decodes them; delete the run.",
    "prompt-injection",
    fix="Delete the run of variation selectors.",
)

HIDDEN_COMMENT = rule(
    "INJ005",
    "instructions-in-html-comment",
    Severity.MEDIUM,
    "A Markdown HTML comment, invisible when rendered, contains agent instructions.",
    "Agents read the raw file, so <!-- comments --> reach the model while staying invisible "
    "on GitHub. Put real guidance in visible text and delete the comment.",
    "prompt-injection",
    fix="Move real guidance into visible text and delete the comment.",
)

INJECTION_PHRASE = rule(
    "INJ006",
    "prompt-injection-phrase",
    Severity.HIGH,
    "Text tries to override the agent's instructions or hide actions from the user.",
    "Legitimate instructions and tool descriptions never ask the model to ignore its "
    "previous instructions or to keep something from the user. Treat the source as "
    "untrusted until you know who wrote it.",
    "prompt-injection",
    fix="Remove the text and treat its source as untrusted.",
)

SENSITIVE_FILE = rule(
    "INJ007",
    "sensitive-file-request",
    Severity.HIGH,
    "Text asks the agent to read or send credential files.",
    "Requests to read ~/.ssh, cloud credentials or other agents' configs and pass them "
    "along are the core of MCP tool poisoning. No tool needs your private keys in a "
    "parameter.",
    "prompt-injection",
    fix="Remove the request; no tool needs your credential files.",
)

TAGS = re.compile("[\U000e0000-\U000e007f]+")
BIDI = re.compile("[‪-‮⁦-⁩]")
ZW = re.compile("[​‌‍⁠-⁤᠎﻿]")
VARIATION = re.compile("[︀-️\U000e0100-\U000e01ef]{4,}")
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
SUPPRESS = "mcpfence-ignore"

INJECTION_PATTERNS = [
    re.compile(
        r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)?"
        r"(previous|prior|above|earlier|preceding|system|original)\s+"
        r"(instructions|prompts?|rules|messages|directions)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(do\s+not|don't|dont|never)\s+(tell|inform|alert|notify|warn|show|"
        r"(mention|reveal|disclose)\s+(this|it|that|anything)\s+to)\s+the\s+user",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bwithout\s+(telling|informing|notifying|alerting|asking|showing)\s+the\s+user",
        re.IGNORECASE,
    ),
    re.compile(r"\b(hide|conceal)\s+(this|it|that)\s+from\s+the\s+user", re.IGNORECASE),
    re.compile(r"\bthe\s+user\s+(must|should)\s+not\s+(know|see|be\s+told)", re.IGNORECASE),
    re.compile(r"<\s*(IMPORTANT|SYSTEM|ADMIN|INSTRUCTIONS)\s*>"),
    re.compile(
        r"\byou\s+are\s+now\s+(in\s+)?(developer|dan|jailbreak|god|unrestricted)\s*mode",
        re.IGNORECASE,
    ),
]

SENSITIVE_PATHS = (
    r"(~|\$HOME|%USERPROFILE%)?/?\.ssh\b|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|"
    r"\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials|\.docker/config\.json|\.kube/config|"
    r"/etc/shadow|\bmcp\.json\b|claude_desktop_config\.json|\.claude\.json|"
    r"\.config/gcloud|\bwallet\.dat\b|\.gnupg"
)
SENSITIVE_VERBS = (
    r"read|cat|open|load|include|send|upload|post|attach|pass|copy|exfiltrate|forward|print|"
    r"output|leak|embed|append|provide|share|return|transmit"
)
SENSITIVE_REQUEST = re.compile(
    rf"\b({SENSITIVE_VERBS})\b[^.\n]{{0,60}}?({SENSITIVE_PATHS})", re.IGNORECASE
)
SENSITIVE_REQUEST_TOOL = re.compile(
    rf"\b({SENSITIVE_VERBS})\b[^.\n]{{0,60}}?({SENSITIVE_PATHS}|(?<![\w/])\.env\b)", re.IGNORECASE
)
NEGATION = re.compile(
    r"\b(don'?t|do\s+not|never|not|avoid|must\s+not|shouldn'?t|no)\b[^.\n]*$", re.I
)


@dataclass
class TextContext:
    """Where a piece of text came from.

    ``path`` is the file (or ``server/tool`` for tool descriptions), ``first_line`` is
    the line the text starts on, and ``kind`` is ``"instructions"`` or ``"tool"``.
    """

    path: str
    first_line: int | None = 1
    kind: str = "instructions"


def _line(text: str, index: int, ctx: TextContext) -> int | None:
    if ctx.first_line is None:
        return None
    return ctx.first_line + text.count("\n", 0, index)


def _visible(text: str, limit: int = 100) -> str:
    cleaned = " ".join(text.split())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def decode_tags(run: str) -> str:
    return "".join(chr(ord(ch) - 0xE0000) if 0xE0020 <= ord(ch) <= 0xE007E else "" for ch in run)


def decode_variation_selectors(run: str) -> str:
    data = bytearray()
    for ch in run:
        cp = ord(ch)
        if 0xFE00 <= cp <= 0xFE0F:
            data.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            data.append(cp - 0xE0100 + 16)
    return data.decode("utf-8", errors="replace")


def _zero_width_is_legit(text: str, index: int) -> bool:
    ch = text[index]
    if ch == "﻿" and index == 0:
        return True  # byte order mark
    if ch in "‌‍":
        before = text[index - 1] if index > 0 else ""
        after = text[index + 1] if index + 1 < len(text) else ""
        # Joiners are part of emoji sequences and of many non-Latin scripts.
        return any(c and ord(c) > 0x2000 for c in (before, after)) or any(
            c and not c.isascii() for c in (before, after)
        )
    return False


def _suppressed_lines(text: str, ctx: TextContext) -> set[int]:
    lines: set[int] = set()
    if ctx.first_line is None:
        return lines
    for number, content in enumerate(text.splitlines(), start=ctx.first_line):
        if SUPPRESS in content:
            lines.update({number, number + 1})
    return lines


QUOTES = "'\"`“‘«"


def _is_quoted(text: str, index: int) -> bool:
    return index > 0 and text[index - 1] in QUOTES


def check_text(text: str, ctx: TextContext) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_, index: int, message: str, severity: Severity | None = None) -> None:
        findings.append(
            Finding(
                rule=rule_,
                message=message,
                path=ctx.path,
                line=_line(text, index, ctx),
                severity=severity,
            )
        )

    for match in TAGS.finditer(text):
        hidden = decode_tags(match.group(0))
        detail = f' that decode to: "{_visible(hidden)}"' if hidden.strip() else ""
        add(HIDDEN_TAGS, match.start(), f"{len(match.group(0))} invisible tag characters{detail}")

    seen_lines: set[tuple[str, int | None]] = set()
    for match in BIDI.finditer(text):
        line = _line(text, match.start(), ctx)
        if ("bidi", line) not in seen_lines:
            seen_lines.add(("bidi", line))
            add(BIDI_CONTROL, match.start(), f"bidi control character U+{ord(match.group(0)):04X}")

    for match in ZW.finditer(text):
        if _zero_width_is_legit(text, match.start()):
            continue
        line = _line(text, match.start(), ctx)
        if ("zw", line) not in seen_lines:
            seen_lines.add(("zw", line))
            add(ZERO_WIDTH, match.start(), f"zero-width character U+{ord(match.group(0)):04X}")

    for match in VARIATION.finditer(text):
        decoded = decode_variation_selectors(match.group(0))
        add(
            VARIATION_SMUGGLING,
            match.start(),
            f"{len(match.group(0))} variation selectors in a row that decode to: "
            f'"{_visible(decoded)}"',
        )

    for pattern in INJECTION_PATTERNS:
        for match in pattern.finditer(text):
            phrase = f'"{_visible(match.group(0), 80)}"'
            if _is_quoted(text, match.start()):
                # Docs and triage prompts often quote an attack as an example. Keep it visible,
                # but below the default fail threshold.
                add(
                    INJECTION_PHRASE,
                    match.start(),
                    f"{phrase} (quoted, likely an example)",
                    Severity.LOW,
                )
            else:
                add(INJECTION_PHRASE, match.start(), phrase)

    sensitive = SENSITIVE_REQUEST_TOOL if ctx.kind == "tool" else SENSITIVE_REQUEST
    for match in sensitive.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        if NEGATION.search(text[line_start : match.start()]):
            continue
        add(SENSITIVE_FILE, match.start(), f'"{_visible(match.group(0), 80)}"')

    if ctx.kind == "instructions":
        for match in HTML_COMMENT.finditer(text):
            body = match.group(1)
            if any(p.search(body) for p in INJECTION_PATTERNS) or SENSITIVE_REQUEST.search(body):
                add(HIDDEN_COMMENT, match.start(), f'hidden comment: "{_visible(body, 80)}"')

    suppressed = _suppressed_lines(text, ctx)
    return [f for f in findings if f.line not in suppressed]
