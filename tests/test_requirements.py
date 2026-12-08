import json
import pytest
from aftercompile.requirements import verify_requirements, validate
from aftercompile.source import Snapshot
from aftercompile.cli import main

BACKEND = 'from flask import Flask\napp = Flask(__name__)\nclass User(db.Model):\n    pass\n@app.get("/api/users")\ndef users():\n    return User.query.all()'
FILES = {"app.py": BACKEND, "client.js": 'fetch("/api/users")'}
def criterion(kind, **fields):
    return {"id": "R1", "description": "Acceptance criterion", "kind": kind, **fields}
def check(kind, files=None, skipped=0, **fields):
    files = FILES if files is None else files
    result = verify_requirements(Snapshot(files, set(files), skipped), {"schema_version":1, "criteria":[criterion(kind, **fields)]})
    return result["criteria"][0]

@pytest.mark.parametrize("kind,fields", [
    ("file", {"path":"app.py"}),
    ("route", {"path":"/api/users","method":"GET"}),
    ("model", {"name":"User"}),
    ("api_connection", {"path":"/api/users","method":"GET"}),
])
def test_static_evidence(kind, fields):
    result = check(kind, **fields)
    assert result["status"] == "evidence_found"
    assert result["evidence"]

def test_missing_route():
    assert check("route", path="/api/missing", method="GET")["status"] == "evidence_missing"

def test_unknown_backend():
    assert check("route", files={"client.js": FILES["client.js"]}, path="/api/users", method="GET")["status"] == "not_verified"

def test_skipped_source():
    assert check("route", skipped=1, path="/api/missing", method="GET")["status"] == "not_verified"

def test_manual_requirement():
    assert check("manual")["status"] == "not_verified"

def test_missing_model_not_proven_absent():
    assert check("model", name="Other")["status"] == "not_verified"

def test_missing_file():
    assert check("file", path="missing.py")["status"] == "evidence_missing"

def test_wrong_method_connection():
    assert check("api_connection", path="/api/users", method="POST")["status"] == "not_verified"

@pytest.mark.parametrize("item", [
    criterion("file", path="../outside.py"),
    criterion("unknown"),
    criterion("route", path="/api/users", method="INVALID"),
])
def test_invalid_criterion(item):
    with pytest.raises(ValueError):
        validate({"schema_version":1,"criteria":[item]})

def test_duplicate_ids():
    item = criterion("manual")
    with pytest.raises(ValueError):
        validate({"schema_version":1,"criteria":[item,item]})

def test_cli(tmp_path):
    project = tmp_path/"project"
    project.mkdir()
    (project/"app.py").write_text(BACKEND, encoding="utf-8")
    spec = tmp_path/"requirements.json"
    spec.write_text(json.dumps({"schema_version":1,"criteria":[criterion("file",path="app.py")]}),encoding="utf-8")
    out = tmp_path/"output"
    args = ["verify",str(project),"--requirements",str(spec),"-o",str(out)]
    assert main(args) == 0
    assert json.loads((out/"requirements-report.json").read_text())["summary"]["evidence_found"] == 1
    assert main(args) == 2
