import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

def results(files):
    return {r["id"]: r for r in scan(Snapshot(files, set(files)))["rules"]}

def test_unlocked_floating_npm():
    rules = results({"package.json": '{"dependencies":{"demo":"*"}}'})
    assert rules["S55"]["findings"] and rules["S56"]["findings"]

def test_monorepo_lockfile():
    rules = results({"apps/web/package.json": '{"dependencies":{"demo":"^1.0.0"}}', "pnpm-lock.yaml": ""})
    assert not rules["S55"]["findings"]
    assert not rules["S56"]["findings"]

def test_python_unbounded_requirements():
    rules = results({"requirements.txt": "flask\nrequests==2.32.5\n# comment\n"})
    assert [f["line"] for f in rules["S55"]["findings"]] == [1]

def test_empty_npm_not_applicable():
    assert not results({"package.json":"{}"})["S56"]["findings"]

@pytest.mark.parametrize("rid,bad,good",[
    ("S06", 'jwt.decode(token,key,options={"verify_signature":False})', 'jwt.decode(token,key,options={"verify_signature":True})'),
    ("S07", 'jwt.decode(token,key,options={"verify_exp":False})', 'jwt.decode(token,key,options={"verify_exp":True})'),
    ("S43", 'response.set_cookie("session",value,httponly=False)', 'response.set_cookie("session",value,httponly=True)'),
    ("P13", 'requests.get(url)', 'requests.get(url,timeout=5)'),
    ("P13", 'httpx.get(url,timeout=None)', 'httpx.get(url,timeout=5)'),
])
def test_config_signal(rid,bad,good):
    assert results({"app.py":bad})[rid]["findings"]
    assert not results({"app.py":good})[rid]["findings"]

def test_httpx_default_timeout_not_flagged():
    assert not results({"app.py":"httpx.get(url)"})["P13"]["findings"]


def test_config_checker_maintainability():
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / "src" / "aftercompile" / "config_checks.py"
    assert not results({"config_checks.py": path.read_text(encoding="utf-8")})["C07"]["findings"]
