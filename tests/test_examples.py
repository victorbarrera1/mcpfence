from pathlib import Path

from mcpfence.models import Severity
from mcpfence.scanner import ScanOptions, scan

EXAMPLES = Path(__file__).parent.parent / "examples"


def test_vulnerable_example_hits_every_family():
    result = scan([EXAMPLES / "vulnerable-project"], ScanOptions())
    found = {f.rule.id for f in result.findings}
    for rule_id in ("MCF001", "MCF002", "MCF004", "MCF006", "MCF007", "MCF008"):
        assert rule_id in found
    for rule_id in ("CLA001", "CLA002", "CLA003", "CLA004", "CDX001", "VSC001"):
        assert rule_id in found
    for rule_id in ("INJ001", "INJ005", "INJ006", "INJ007"):
        assert rule_id in found
    assert result.worst() is Severity.CRITICAL
    assert not result.errors


def test_safe_example_is_clean():
    result = scan([EXAMPLES / "safe-project"], ScanOptions())
    assert result.findings == []
    assert len(result.servers) == 4
