import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

def rule_result(rule, code):
    report = scan(Snapshot({"app.py": code}, {"app.py"}))
    return next(item for item in report["rules"] if item["id"] == rule)

@pytest.mark.parametrize("rule,unsafe,safe", [
    ("S03", '@app.route("/profile")\ndef profile():\n    return "ok"', '@app.route("/profile")\n@login_required\ndef profile():\n    return "ok"'),
    ("S04", '@app.route("/admin/users")\n@login_required\ndef users():\n    return "ok"', '@app.route("/admin/users")\n@admin_required\ndef users():\n    return "ok"'),
    ("S05", '@app.route("/admin")\ndef panel():\n    return "ok"', '@app.route("/admin")\n@admin_required\ndef panel():\n    return "ok"'),
    ("S12", 'user.role = request.json["role"]', 'user.role = default_role'),
    ("S12", 'User(is_admin=request.json["is_admin"])', 'User(is_admin=False)'),
    ("S36", 'User(**request.get_json())', 'User(name=request.json["name"])'),
])
def test_access_signals(rule, unsafe, safe):
    prefix = "from flask import Flask, request\n"
    assert rule_result(rule, prefix + unsafe)["findings"]
    assert not rule_result(rule, prefix + safe)["findings"]

def test_public_routes_not_flagged():
    result = rule_result("S03", 'from flask import Flask\n@app.route("/login")\ndef login():\n    return "ok"')
    assert result["status"] == "not_verified"

def test_global_hook_avoids_missing_guard_claim():
    code = 'from flask import Flask\n@app.before_request\ndef guard():\n    check()\n@app.route("/admin")\ndef panel():\n    return "ok"'
    assert not rule_result("S05", code)["findings"]

def test_custom_decorator_requires_context():
    code = 'from flask import Flask\n@app.route("/admin")\n@custom_policy\ndef panel():\n    return "ok"'
    assert not rule_result("S05", code)["findings"]

def test_explicit_inline_auth_avoids_missing_guard_claim():
    code = 'from flask import Flask\n@app.route("/admin")\ndef panel():\n    if not current_user.is_admin:\n        abort(403)\n    return "ok"'
    assert not rule_result("S05", code)["findings"]
