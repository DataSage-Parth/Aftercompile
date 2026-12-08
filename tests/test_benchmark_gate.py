from aftercompile.benchmark import run_benchmark
from aftercompile.release_gate import assess
from aftercompile.engine import scan
from aftercompile.source import Snapshot

def test_targeted_benchmark():
    result = run_benchmark()
    assert result["cases"] == 34
    assert result["counts"] == {"tp":17,"tn":17,"fp":0,"fn":0}

def test_release_gate_does_not_certify_no_signal():
    report = scan(Snapshot({"app.py":"print(1)"},{"app.py"}))
    gate = assess(report)
    assert gate["status"] == "not_ready"
    assert gate["counts"]["not_verified"] > 0

def test_release_gate_skipped_files():
    report = scan(Snapshot({"app.py":"print(1)"},{"app.py"},1))
    assert any("skipped" in reason for reason in assess(report)["blockers"])

def test_new_checks_detect_and_clear():
    files = {"app.py":'from datetime import datetime\ndatetime.utcnow()\napp.config["MAX_CONTENT_LENGTH"] = None',".env.local":"DEMO=1"}
    report = scan(Snapshot(files,set(files)))
    by_id = {r["id"]:r for r in report["rules"]}
    assert all(by_id[r]["findings"] for r in ("F22","S37","D02"))
    files["app.py"] = 'from datetime import datetime, timezone\ndatetime.now(timezone.utc)\napp.config["MAX_CONTENT_LENGTH"] = 1024'
    files[".env.example"] = "DEMO=example"
    by_id = {r["id"]:r for r in scan(Snapshot(files,set(files)))["rules"]}
    assert not any(by_id[r]["findings"] for r in ("F22","S37","D02"))
