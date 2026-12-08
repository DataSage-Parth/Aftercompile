import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

def result(files,row=None):
    return scan(Snapshot(files,set(files)),review_evidence={"schema_version":1,"as_of":"2026-01-01","observations":[row]} if row is not None else None)

def rule(report,rid):
    return next(r for r in report["rules"] if r["id"]==rid)

CASES=[
    ("S13",{"kind":"frontend_auth","frontend_denied":True,"server_returned_protected_data":True},{"server_returned_protected_data":False}),
    ("F10",{"kind":"loading_state","scenario_observed":True,"feedback_visible":False},{"feedback_visible":True}),
    ("F11",{"kind":"empty_state","scenario_observed":True,"feedback_visible":False},{"feedback_visible":True}),
    ("D09",{"kind":"backup_restore","restore_tested":True,"restore_succeeded":True,"backup_age_hours":48,"max_backup_age_hours":24},{"backup_age_hours":12}),
]
@pytest.mark.parametrize("rid,row,change",CASES)
@pytest.mark.parametrize("positive",[True,False])
def test_observation(rid,row,change,positive):
    evidence={**row,"path":"app.py"}
    if not positive:
        evidence.update(change)
    assert bool(rule(result({"app.py":"x=1"},evidence),rid)["findings"]) is positive

@pytest.mark.parametrize("kind,rid,extra",[("registry_missing","S54",{"status":"not_found"}),("dependency_usage","C14",{"uses":0,"inventory_complete":True})])
@pytest.mark.parametrize("declared",[True,False])
def test_package(kind,rid,extra,declared):
    row={"kind":kind,"path":"requirements.txt","ecosystem":"PyPI","name":"demo_pkg",**extra}
    assert bool(rule(result({"requirements.txt":"Demo-Pkg==1.0" if declared else "other==1.0"},row),rid)["findings"]) is declared

def test_history_redacted():
    row={"kind":"history_secret","path":"deleted.py","commit":"a"*40,"line":3,"redacted":True}
    report=result({},row)
    assert rule(report,"S20")["findings"]
    assert "a"*40 not in str(report)
    assert "deleted.py" not in str(report)

def test_history_raw_rejected():
    row={"kind":"history_secret","path":"deleted.py","commit":"a"*40,"line":3,"redacted":True,"secret":"do not include"}
    with pytest.raises(ValueError):
        result({},row)

def test_complexity_budget():
    row={"kind":"complexity_budget","path":"app.py","function":"work","max_decisions":0}
    assert rule(result({"app.py":"def work(x):\n    if x:\n        return 1"},row),"C23")["findings"]
    assert not rule(result({"app.py":"def work(x):\n    return x"},row),"C23")["findings"]

def test_mixed_style():
    assert rule(result({"app.py":"def get_item():\n    return 1\ndef getOther():\n    return 2"}),"C15")["findings"]
    assert not rule(result({"app.py":"def get_item():\n    return 1\ndef get_other():\n    return 2"}),"C15")["findings"]

def test_wrapper():
    assert rule(result({"app.py":"class Wrapper:\n    def run(self,x):\n        return work(x)"}),"V11")["findings"]
    assert not rule(result({"app.py":"class Wrapper:\n    def run(self,x):\n        return work(x+1)"}),"V11")["findings"]

def test_unprovided_observations():
    report=result({"app.py":"x=1"})
    assert all(rule(report,rid)["status"]=="not_verified" for rid in ["S13","S20","S54","C14","C23","F10","F11","D09"])

def test_zero_body_limit_not_unlimited():
    assert not rule(result({"app.py":'app.config["MAX_CONTENT_LENGTH"]=0'}),"S37")["findings"]
