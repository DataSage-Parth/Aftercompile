import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

CASES = [
    ("P12",'@app.get("/work")\ndef run():\n    subprocess.run(args)','def run():\n    subprocess.run(args)'),
    ("C16",'@app.post("/create")\ndef create():\n    db.create_all()','def setup():\n    db.create_all()'),
    ("P15","create_engine(url, poolclass=NullPool)","create_engine(url)"),
    ("P25","send_file(path, max_age=0)","send_file(path, max_age=3600)"),
    ("P32","json.dumps(payload, indent=12)","json.dumps(payload)"),
    ("P28","scheduler.add_job(task, seconds=1)","scheduler.add_job(task, seconds=60)"),
    ("P33","while True:\n    client.responses.create(input=data)","for item in items:\n    client.responses.create(input=item)"),
    ("C08","class widget:\n    pass","class Widget:\n    pass"),
]
def hits(rule,files,skipped=0):
    result=scan(Snapshot(files,set(files),skipped))
    return next(r["findings"] for r in result["rules"] if r["id"]==rule)

@pytest.mark.parametrize("rule,bad,good",CASES)
@pytest.mark.parametrize("positive",[True,False])
def test_workload(rule,bad,good,positive):
    assert bool(hits(rule,{"app.py":bad if positive else good})) is positive

def test_direct_cycle():
    assert len(hits("C13",{"a.py":"import b","b.py":"import a"}))==2

def test_acyclic():
    assert not hits("C13",{"a.py":"import b","b.py":"x=1"})

def test_relative_cycle():
    files={"pkg/__init__.py":"","pkg/a.py":"from . import b","pkg/b.py":"from . import a"}
    assert len(hits("C13",files))==2

def test_skipped_sources():
    assert not hits("C13",{"a.py":"import b","b.py":"import a"},1)

def test_nested_import_not_module_cycle():
    assert not hits("C13",{"a.py":"def f():\n    import b","b.py":"import a"})
