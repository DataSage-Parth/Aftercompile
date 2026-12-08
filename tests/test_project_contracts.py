import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

APP='from flask import Flask\napp=Flask(__name__)\n@app.get("/api/items")\ndef items():\n    return []\n'
def audit(files,contract,skipped=0):
    return scan(Snapshot(files,set(files),skipped),contracts={"schema_version":1,"contracts":[contract]})
def hits(result,rid):
    return next(r["findings"] for r in result["rules"] if r["id"]==rid)

CRUD={"kind":"crud","anchor":"app.py","operations":{"create":{"path":"/api/items","method":"POST"},"read":{"path":"/api/items","method":"GET"},"update":{"path":"/api/items/<int:id>","method":"PATCH"},"delete":{"path":"/api/items/<int:id>","method":"DELETE"}}}
def test_crud_gap():
    assert hits(audit({"app.py":APP},CRUD),"F19")

def test_crud_complete():
    app=APP+'\n@app.post("/api/items")\ndef create():\n    pass\n@app.patch("/api/items/<int:id>")\ndef update(id):\n    pass\n@app.delete("/api/items/<int:id>")\ndef delete(id):\n    pass'
    assert not hits(audit({"app.py":app},CRUD),"F19")

def test_skipped_crud():
    assert not hits(audit({"app.py":APP},CRUD,1),"F19")

@pytest.mark.parametrize("kind,rid,anchor",[("layout","C22","app.py"),("readme_claim","V20","README.md")])
@pytest.mark.parametrize("missing",[True,False])
def test_required_file(kind,rid,anchor,missing):
    files={anchor:"Feature claim"}
    if not missing:
        files["feature.py"]="pass"
    row={"kind":kind,"anchor":anchor,"required_file":"feature.py","line":1}
    assert bool(hits(audit(files,row),rid)) is missing

def test_import_boundary():
    row={"kind":"forbidden_import","anchor":"app.py","module":"internal.storage"}
    assert hits(audit({"app.py":"from internal.storage.db import read"},row),"V12")
    assert not hits(audit({"app.py":"from internal.storage_tools import read"},row),"V12")

def test_ui_feature():
    row={"kind":"ui_feature","anchor":"client.js","path":"/api/missing","method":"GET"}
    files={"app.py":APP,"client.js":'fetch("/api/missing")'}
    assert hits(audit(files,row),"V13")
    files["app.py"]+= '\n@app.get("/api/missing")\ndef missing():\n    return []'
    assert not hits(audit(files,row),"V13")

def test_ui_dynamic_call_unverified():
    row={"kind":"ui_feature","anchor":"client.js","path":"/api/missing","method":"GET"}
    assert not hits(audit({"app.py":APP,"client.js":"fetch(url)"},row),"V13")

def test_invalid_path():
    with pytest.raises(ValueError):
        audit({"app.py":APP},{"kind":"layout","anchor":"app.py","required_file":"../secret"})

def test_readme_line_invalid():
    with pytest.raises(ValueError):
        audit({"README.md":"Claim"},{"kind":"readme_claim","anchor":"README.md","required_file":"feature.py","line":2})
