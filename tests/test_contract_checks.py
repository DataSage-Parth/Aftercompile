import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot
from aftercompile.regression import fingerprint

def hits(rule,files,skipped=0):
    result=scan(Snapshot(files,set(files),skipped))
    return next(r["findings"] for r in result["rules"] if r["id"]==rule)

CASES=[
    ("V03","app.py","import json\njson.parse(data)","import json\njson.loads(data)"),
    ("F21","app.py",'@app.post("/webhook")\ndef payment_webhook():\n    event=stripe.Event.construct_from(payload,key)','@app.post("/webhook")\ndef payment_webhook():\n    event=stripe.Webhook.construct_event(payload,sig,secret)'),
    ("D18","deployment.yaml","kind: Deployment\nspec:\n  revisionHistoryLimit: 0","kind: Deployment\nspec:\n  revisionHistoryLimit: 3"),
    ("U11","style.css","@media (max-width: 480px) { .card { min-width: 800px; } }","@media (max-width: 480px) { .card { min-width: 200px; } }"),
]
@pytest.mark.parametrize("rid,path,bad,good",CASES)
@pytest.mark.parametrize("positive",[True,False])
def test_contract_signals(rid,path,bad,good,positive):
    assert bool(hits(rid,{path:bad if positive else good})) is positive

APP='from flask import Flask, request, url_for\napp=Flask(__name__)\n@app.post("/api/save")\ndef save():\n    email=request.form["email"]\n    return "ok"\n'

def test_endpoint_name():
    assert hits("V02",{"app.py":APP+'url_for("missing")'})
    assert not hits("V02",{"app.py":APP+'url_for("save")'})

def test_explicit_endpoint_name():
    assert not hits("V02",{"app.py":APP.replace('app.post("/api/save")','app.post("/api/save",endpoint="custom")')+'url_for("custom")'})

def test_form_contract():
    files={"app.py":APP,"index.html":'<form method="post" action="/api/save"><input name="name"></form>'}
    assert hits("F07",files)
    files["index.html"]=files["index.html"].replace('name="name"','name="email"')
    assert not hits("F07",files)

def test_path_case():
    assert hits("F04",{"app.py":APP,"client.js":'fetch("/api/Save")'})
    assert not hits("F04",{"app.py":APP,"client.js":'fetch("/api/save")'})

def test_unknown_inventory():
    assert not hits("V02",{"app.py":APP+'url_for("missing")'},1)

def test_source_not_in_fingerprint():
    finding={"rule_id":"S18","path":"app.py","explanation":"Secret key detected"}
    assert fingerprint(finding,'key="alpha"')==fingerprint(finding,'key="beta"')
