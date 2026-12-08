import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

def hits(rule,files,skipped=0):
    result=scan(Snapshot(files,set(files),skipped))
    return next(r["findings"] for r in result["rules"] if r["id"]==rule)

CASES=[
    ("D12","sentry_sdk.init(dsn=None)","sentry_sdk.init(dsn=config.dsn)"),
    ("D21","sentry_sdk.init(send_default_pii=True)","sentry_sdk.init(send_default_pii=False)"),
    ("C17",'x="count"+1','x="count"+str(1)'),
    ("V05",'@app.get("/api/items")\ndef items():\n    return {"mock": True, "source": "live"}','@app.get("/api/items")\ndef items():\n    return {"mock": True, "source": "demo"}'),
]
@pytest.mark.parametrize("rule,bad,good",CASES)
@pytest.mark.parametrize("positive",[True,False])
def test_lifecycle(rule,bad,good,positive):
    assert bool(hits(rule,{"app.py":bad if positive else good})) is positive

def test_missing_local_callable():
    files={"pkg/__init__.py":"","pkg/app.py":"from .helpers import missing\nmissing()","pkg/helpers.py":"__all__=['present']\ndef present():\n    pass"}
    assert hits("V01",files)

def test_private_callable_exists():
    files={"pkg/__init__.py":"","pkg/app.py":"from .helpers import present\npresent()","pkg/helpers.py":"__all__=[]\ndef present():\n    pass"}
    assert not hits("V01",files)

def test_dynamic_module_skipped():
    files={"pkg/__init__.py":"","pkg/app.py":"from .helpers import missing\nmissing()","pkg/helpers.py":"__all__=[]\nfrom other import *"}
    assert not hits("V01",files)
