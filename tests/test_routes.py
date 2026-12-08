from aftercompile.engine import scan
from aftercompile.source import Snapshot

APP = 'from flask import Flask\napp = Flask(__name__)\n@app.get("/api/users")\ndef users():\n    return []\n'

def results(frontend, backend=APP, extra=None, skipped=0):
    files = {"app.py": backend, "frontend.js": frontend}
    files.update(extra or {})
    report = scan(Snapshot(files, set(files), skipped))
    return {r["id"]: r for r in report["rules"]}

def test_missing_api():
    assert results('fetch("/api/missing")')["F05"]["findings"]
    assert not results('fetch("/api/users")')["F05"]["findings"]

def test_method_mismatch():
    assert results('fetch("/api/users", {method: "POST"})')["F06"]["findings"]
    assert not results('axios.get("/api/users")')["F06"]["findings"]

def test_parameter_routes():
    backend = APP.replace("/api/users", "/api/users/<int:user_id>")
    assert not results('fetch("/api/users/42")', backend)["F05"]["findings"]
    assert results('fetch("/api/users/abc")', backend)["F05"]["findings"]

def test_ignore_comments_and_dynamic_methods():
    assert not results('// fetch("/api/missing")\nfetch("/api/users", {method: m})')["F05"]["findings"]
    assert not results('fetch("/api/users", {method: m})')["F06"]["findings"]
    assert not results('const x = \'fetch("/api/missing")\'')["F05"]["findings"]

def test_unresolved_blueprint_prevents_absence_claim():
    assert results('fetch("/api/missing")', APP + '\napp.register_blueprint(bp)')["F05"]["status"] == "not_verified"

def test_skipped_files_prevent_absence_claim():
    assert results('fetch("/api/missing")', skipped=1)["F05"]["status"] == "not_verified"

def test_no_flask_backend():
    assert results('fetch("/api/missing")', "x = 1")["F05"]["status"] == "not_verified"

def test_route_method_options():
    assert not results('fetch("/api/users", {method: "HEAD"})')["F06"]["findings"]
    assert not results('fetch("/api/users", {method: "OPTIONS"})')["F06"]["findings"]
