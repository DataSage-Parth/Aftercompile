from aftercompile.regression import compare_reports
from aftercompile.engine import scan
from aftercompile.source import Snapshot

def report(source):
    return scan(Snapshot({"app.py":source},{"app.py"}))

def test_line_shift_stable():
    before = report("eval(value)")
    after = report("\n\neval(value)")
    result = compare_reports(before, after)
    assert not [f for f in result["newly_reported"] if f["rule_id"] == "S35"]
    assert any(pair["after"]["rule_id"] == "S35" for pair in result["persistent"])

def test_new_high():
    result = compare_reports(report("x = 1"), report("eval(value)"))
    assert result["new_high_or_critical"] >= 1

def test_disappearance_not_verified_fix():
    result = compare_reports(report("eval(value)"), report("x = 1"))
    assert any(f["rule_id"] == "S35" for f in result["no_longer_reported"])
    assert "not proof" in result["limitations"]

def test_repeated_identical_findings_preserved():
    result = compare_reports(report("eval(value)"),report("eval(value)\neval(value)"))
    assert len([f for f in result["newly_reported"] if f["rule_id"] == "S35"]) == 1

def test_different_versions_not_comparable():
    before, after = report("x=1"), report("x=1")
    before["scanner_version"] = "0.1.0"
    assert not compare_reports(before,after)["comparable_scanner_versions"]
