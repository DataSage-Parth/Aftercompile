import json
from aftercompile.architecture import build_architecture, render_html
from aftercompile.source import Snapshot
from aftercompile.cli import main

BACKEND = """from flask import Flask
app = Flask(__name__)
class User(db.Model):
    pass
@app.get("/api/users")
def users():
    return User.query.all()
"""
def graph(js, backend=BACKEND, skipped=0):
    files = {"app.py": backend, "frontend.js": js}
    return build_architecture(Snapshot(files, set(files), skipped))

def test_route_and_model_links():
    g = graph('fetch("/api/users")')
    assert {n["kind"] for n in g["nodes"]} == {"request", "route", "model"}
    assert {e["kind"] for e in g["edges"]} == {"path_candidate", "local_model_reference"}

def test_method_mismatch():
    g = graph('axios.post("/api/users")')
    assert any(e.get("method_compatible") is False for e in g["edges"])

def test_missing_request_path():
    g = graph('fetch("/api/missing")')
    assert next(n for n in g["nodes"] if n["kind"] == "request")["status"] == "unmatched"

def test_incomplete_inventory():
    g = graph('fetch("/api/missing")', skipped=1)
    assert next(n for n in g["nodes"] if n["kind"] == "request")["status"] == "unresolved"

def test_blueprint_uncertainty():
    g = graph('fetch("/api/missing")', BACKEND + "\napp.register_blueprint(bp)")
    assert not g["route_inventory_complete_for_supported_subset"]

def test_no_backend():
    g = graph('fetch("/api/users")', "")
    assert not g["edges"]
    assert next(n for n in g["nodes"] if n["kind"] == "request")["status"] == "unresolved"

def test_html_escaping():
    g = graph('fetch("/api/users")', BACKEND.replace("/api/users", "/api/<string:user>"))
    assert "&lt;string:user&gt;" in render_html(g)

def test_architecture_cli(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project/"app.py").write_text(BACKEND, encoding="utf-8")
    (project/"frontend.js").write_text('fetch("/api/users")', encoding="utf-8")
    out = tmp_path / "output"
    assert main(["map", str(project), "-o", str(out)]) == 0
    assert json.loads((out/"architecture.json").read_text(encoding="utf-8"))["edges"]
    assert (out/"architecture.html").exists()
    assert main(["map", str(project), "-o", str(out)]) == 2
