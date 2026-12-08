import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot
from aftercompile.runtime_measurements import METRICS

def snapshot():
    return Snapshot({"app.py":"x = 1"},{"app.py"})

def data(metric,observed=20,budget=10,path="app.py"):
    return {"schema_version":1,"as_of":"2026-01-01","measurements":[{"metric":metric,"path":path,"observed":observed,"budget":budget}]}

def rule(report,rid):
    return next(r for r in report["rules"] if r["id"]==rid)

@pytest.mark.parametrize("metric",list(METRICS))
@pytest.mark.parametrize("breach",[True,False])
def test_measurement(metric,breach):
    result=scan(snapshot(),measurements=data(metric,20 if breach else 10))
    found=rule(result,METRICS[metric][0])
    assert bool(found["findings"]) is breach
    assert found["status"]==("needs_review" if breach else "no_signal")
    assert result["runtime_measurements"]["budget_breaches"]==int(breach)
    if breach:
        assert found["findings"][0]["evidence_kind"]=="imported_measurement"

def test_no_measurement():
    assert rule(scan(snapshot()),"P11")["status"]=="not_verified"

@pytest.mark.parametrize("value",[True,-1,float("inf"),float("nan"),"20"])
def test_invalid_value(value):
    with pytest.raises(ValueError):
        scan(snapshot(),measurements=data("client_cpu_ms",value))

def test_missing_path():
    with pytest.raises(ValueError):
        scan(snapshot(),measurements=data("client_cpu_ms",path="../app.py"))

def test_duplicate_measurement():
    evidence=data("client_cpu_ms")
    evidence["measurements"]*=2
    with pytest.raises(ValueError):
        scan(snapshot(),measurements=evidence)
