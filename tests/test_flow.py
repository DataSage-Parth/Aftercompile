import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

def findings(rule, source):
    report = scan(Snapshot({"app.py": source}, {"app.py"}))
    return next(r["findings"] for r in report["rules"] if r["id"] == rule)

PREFIX = "from flask import request, redirect, render_template_string\nimport requests as http\n"

@pytest.mark.parametrize("rule,body", [
    ("S24", 'value = request.args.get("q")\n    query = "SELECT id FROM items WHERE name=" + value\n    db.execute(query)'),
    ("S27", 'url = request.args["url"]\n    http.get(url, timeout=5)'),
    ("S29", 'path = request.args["file"]\n    open(path)'),
    ("S31", 'target = request.args["next"]\n    redirect(target)'),
    ("S33", 'template = request.args["template"]\n    render_template_string(template)'),
    ("S35", 'expression = request.form["value"]\n    eval(expression)'),
])
def test_request_alias_flow(rule, body):
    source = PREFIX + "def route():\n    " + body
    assert any("Request-derived value" in f["explanation"] for f in findings(rule, source))

def test_safe_parameterized_query():
    source = PREFIX + 'def route():\n    value = request.args["q"]\n    db.execute("SELECT id FROM items WHERE name=?", (value,))'
    assert not findings("S24", source)

def test_overwrite_kills_flow():
    source = PREFIX + 'def route():\n    url = request.args["url"]\n    url = "https://example.invalid"\n    http.get(url, timeout=5)'
    assert not findings("S27", source)

def test_unknown_transformation_not_claimed():
    source = PREFIX + 'def route():\n    url = request.args["url"]\n    url = approved_destination(url)\n    http.get(url, timeout=5)'
    assert not findings("S27", source)

def test_branch_invalidates_straight_line_evidence():
    source = PREFIX + 'def route():\n    url = request.args["url"]\n    if allowed(url):\n        url = approved_destination(url)\n    http.get(url, timeout=5)'
    assert not findings("S27", source)

def test_fstring_propagation():
    source = PREFIX + 'def route():\n    filename = request.args["file"]\n    path = f"uploads/{filename}"\n    open(path)'
    assert any("Request-derived value" in f["explanation"] for f in findings("S29", source))
