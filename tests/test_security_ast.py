import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot, load

def result(rule, source, path="app.py"):
    report = scan(Snapshot({path: source}, {path}))
    return next(item for item in report["rules"] if item["id"] == rule)

@pytest.mark.parametrize("rule,unsafe,safe", [
    ("S01", 'user.password = request.form["password"]', 'user.password = hash_password(request.form["password"])'),
    ("S01", 'User(password=request.form["password"])', 'User(password=hash_password(request.form["password"]))'),
    ("S07", 'jwt.encode({"sub": "a"}, key)', 'jwt.encode({"sub": "a", "exp": expiry}, key)'),
    ("S26", 'app.config["WTF_CSRF_ENABLED"] = False', 'app.config["WTF_CSRF_ENABLED"] = True'),
    ("S27", 'requests.get(request.args["url"])', 'requests.get("https://example.invalid")'),
    ("S27", 'httpx.request("GET", url=request.args.get("url"))', 'httpx.request("GET", url=approved_url)'),
    ("S29", 'open(request.args["path"])', 'open(approved_path)'),
    ("S30", 'upload.save(upload.filename)', 'upload.save(server_generated_path)'),
    ("S31", 'redirect(request.args.get("next"))', 'redirect("/home")'),
])
def test_ast_security(rule, unsafe, safe):
    prefix = "from flask import request, redirect\nimport jwt\nimport requests\nimport httpx\n"
    assert result(rule, prefix + unsafe)["findings"]
    assert not result(rule, prefix + safe)["findings"]

def test_ast_ignores_strings_and_comments():
    source = 'from flask import request, redirect\n# redirect(request.args["next"])\ntext = "jwt.encode({})"'
    assert not result("S31", source)["findings"]
    assert not result("S07", source)["findings"]

def test_jwt_dynamic_payload_not_verified():
    assert result("S07", "jwt.encode(payload, key)")["status"] == "not_verified"

def test_request_alias():
    assert result("S27", 'from flask import request as req\nrequests.get(req.args.get("url"))')["findings"]

def test_env_and_key_files_read(tmp_path):
    (tmp_path / ".env").write_text('api_key = "SYNTHETIC0123456789"')
    (tmp_path / ".env.production").write_text('secret_key = "synthetic-secret"')
    (tmp_path / "example.pem").write_text("-----BEGIN PRIVATE KEY-----")
    report = scan(load(tmp_path))
    by_id = {r["id"]: r for r in report["rules"]}
    assert any(f["path"] == ".env" for f in by_id["S15"]["findings"])
    assert any(f["path"] == ".env.production" for f in by_id["S18"]["findings"])
    assert any(f["severity"] == "critical" for f in by_id["S19"]["findings"])
