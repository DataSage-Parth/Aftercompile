import json
from aftercompile.engine import scan
from aftercompile.source import Snapshot
from aftercompile.report import generate
from aftercompile.architecture import build_architecture

def test_dashboard_sections(tmp_path):
    report=scan(Snapshot({"app.py":"eval(value)"},{"app.py"}))
    generate(report,tmp_path)
    html=(tmp_path/"report.html").read_text(encoding="utf-8")
    assert 'id="summary"' in html and 'id="findings"' in html and 'id="coverage"' in html
    assert "not a security certificate" in html
    from aftercompile.report_clipboard import COPY_SCRIPT, script_hash
    assert "Content-Security-Policy" in html and script_hash() in html
    assert html.count("<script>") == 1 and "<script>" + COPY_SCRIPT + "</script>" in html
    assert "No optional external evidence supplied" in html

def test_report_external_evidence(tmp_path):
    snapshot=Snapshot({"app.py":"x=1"},{"app.py"})
    data={"schema_version":1,"as_of":"2026-01-01","observations":[{"kind":"loading_state","path":"app.py","scenario_observed":True,"feedback_visible":False}]}
    report=scan(snapshot,review_evidence=data)
    generate(report,tmp_path)
    html=(tmp_path/"report.html").read_text(encoding="utf-8")
    assert "Review observations" in html and "imported_observation" in html
    assert "not independently authenticated" in html
    assert "Review observations" in (tmp_path/"report.md").read_text(encoding="utf-8")

def test_architecture_total_node_cap(monkeypatch):
    import aftercompile.architecture as arch
    monkeypatch.setattr(arch,"LIMIT",3)
    app='from flask import Flask\napp=Flask(__name__)\n@app.get("/api/a")\ndef a():\n    return []\n@app.get("/api/b")\ndef b():\n    return []\n'
    files={"app.py":app,"client.js":'fetch("/api/a"); fetch("/api/b");'}
    graph=build_architecture(Snapshot(files,set(files)))
    assert graph["truncated"] and len(graph["nodes"])<=3
    assert not graph["route_inventory_complete_for_supported_subset"]
    assert len(graph["edges"])<=3
    ids={node["id"] for node in graph["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in graph["edges"])
