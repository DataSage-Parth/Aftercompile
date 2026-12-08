import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

def report(files,advisories=None):
    return scan(Snapshot(files,set(files)),advisories=advisories)

def hits(rule,files,advisories=None):
    return next(r["findings"] for r in report(files,advisories)["rules"] if r["id"]==rule)

DATA={"schema_version":1,"as_of":"2026-01-01","advisories":[{"ecosystem":"PyPI","name":"demo_pkg","version":"1.0","id":"DEMO-1"},{"ecosystem":"npm","name":"@demo/pkg","version":"2.0","id":"DEMO-2"}]}

def test_exact_advisory():
    found=hits("S51",{"requirements.txt":"Demo-Pkg==1.0"},DATA)
    assert found and found[0]["evidence_kind"]=="imported_advisory"

def test_different_version():
    result=report({"requirements.txt":"demo-pkg==1.1"},DATA)
    assert next(r["status"] for r in result["rules"] if r["id"]=="S51")=="not_verified"

def test_no_advisory_input():
    assert not hits("S51",{"requirements.txt":"demo-pkg==1.0"})

def test_npm_lock():
    assert hits("S51",{"package-lock.json":'{"packages":{"node_modules/@demo/pkg":{"version":"2.0"}}}'},DATA)

def test_invalid_advisory():
    with pytest.raises(ValueError):
        report({"requirements.txt":"demo-pkg==1.0"},{"schema_version":1,"as_of":"bad","advisories":[]})

CASES=[
    ("S58",".github/workflows/ci.yml","permissions: write-all","permissions: read-all"),
    ("C21","app.py",'@app.get("/api/items")\ndef items():\n    if empty:\n        return {"items":[]}\n    return {"data":items}','@app.get("/api/items")\ndef items():\n    if empty:\n        return {"items":[]}\n    return {"items":items}'),
    ("F20","app.py","x=1/0","x=1/2"),
    ("P23","index.html",'<input type="search" oninput="fetch(url)">','<input type="search" oninput="debouncedSearch()">'),
]
@pytest.mark.parametrize("rid,path,bad,good",CASES)
@pytest.mark.parametrize("positive",[True,False])
def test_integrity(rid,path,bad,good,positive):
    assert bool(hits(rid,{path:bad if positive else good})) is positive

def test_migration_gap():
    assert hits("D08",{"app.py":"db.create_all()"})

def test_migration_present():
    assert not hits("D08",{"app.py":"db.create_all()","migrations/versions/init.py":"pass"})
