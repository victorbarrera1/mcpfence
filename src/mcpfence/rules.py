"""Registry of every rule mcpfence knows about."""

from __future__ import annotations

from mcpfence.models import Rule, Severity

REGISTRY: dict[str, Rule] = {}

DOCS_URL = "https://github.com/victorbarrera1/mcpfence/blob/main/docs/rules.md"


def rule(
    id: str,
    name: str,
    severity: Severity,
    summary: str,
    help: str,
    category: str,
    fix: str = "",
) -> Rule:
    """Create a rule and add it to the registry. Rule ids must be unique."""
    if id in REGISTRY:
        raise ValueError(f"duplicate rule id {id}")
    created = Rule(
        id=id,
        name=name,
        severity=severity,
        summary=summary,
        help=help,
        category=category,
        fix=fix,
    )
    REGISTRY[id] = created
    return created


def all_rules() -> list[Rule]:
    # Importing the check modules registers their rules.
    from mcpfence import checks, inspect  # noqa: F401

    return sorted(REGISTRY.values(), key=lambda r: r.id)


def rule_url(rule_id: str) -> str:
    return f"{DOCS_URL}#{rule_id.lower()}"
