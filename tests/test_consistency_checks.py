import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

CASES=[
    ("S44","app.py",'@app.get("/internal/stats")\ndef stats():\n    return data','@app.get("/internal/stats")\n@login_required\ndef stats():\n    return data'),
    ("V08","app.py",'@app.get("/api/users")\n@login_required\n@jwt_required()\ndef users():\n    return data','@app.get("/api/users")\n@jwt_required()\ndef users():\n    return data'),
    ("V07","app.py",'if status == "pending" and status == "approved":\n    save()','if status == "pending" or status == "approved":\n    save()'),
    ("V19","app.py","from collections import Mapping","from collections.abc import Mapping"),
    ("S34","app.py",'from flask import request\n@app.get("/api/items")\ndef items():\n    n=int(request.args["n"])\n    return str(n)','from flask import request\n@app.get("/api/items")\ndef items():\n    n=request.args.get("n",type=int)\n    return str(n)'),
    ("U03","index.html",'<p style="color: white; background-color: white">Text</p>','<p style="color: black; background-color: white">Text</p>'),
]
def hits(rule,files,skipped=0):
    result=scan(Snapshot(files,set(files),skipped))
    return next(r["findings"] for r in result["rules"] if r["id"]==rule)

@pytest.mark.parametrize("rule,path,bad,good",CASES)
@pytest.mark.parametrize("positive",[True,False])
def test_consistency(rule,path,bad,good,positive):
    assert bool(hits(rule,{path:bad if positive else good})) is positive

APP='from flask import Flask\napp=Flask(__name__)\n@app.get("/api/save")\ndef a():\n    return "a"\n'
DUPLICATE='@app.get("/api/save")\ndef b():\n    return "b"'

def test_duplicate_route():
    assert hits("V16",{"app.py":APP+DUPLICATE})

def test_distinct_methods():
    assert not hits("V16",{"app.py":APP+DUPLICATE.replace("app.get","app.post")})

def test_skipped_route_inventory():
    assert not hits("V16",{"app.py":APP+DUPLICATE},1)

def test_internal_global_hook():
    source='@app.before_request\ndef check():\n    authorize()\n@app.get("/internal/stats")\ndef stats():\n    return data'
    assert not hits("S44",{"app.py":source})
