import json
from aftercompile.engine import scan
from aftercompile.source import Snapshot
from aftercompile.guidance import load_guidance, finding_entries, master_sections
from aftercompile.report import generate

def audit():
    files = {"app.py": "eval(value)\napp.run(debug=True)\nUser.query.all()\nUser.query.all()"}
    return scan(Snapshot(files, set(files)))

def test_guidance_covers_catalogue():
    report = audit()
    guide = load_guidance()
    assert set(guide) == {r["id"] for r in report["rules"]}
    assert all(len(s.split()) >= 12 and s.count(".") >= 2 for s in guide.values())

def test_complete_prompt_includes_every_occurrence_and_unverified():
    report = audit()
    entries = finding_entries(report)
    text = "\n".join(master_sections(report, entries))
    assert len(entries) == report["finding_count"]
    for fid, r, f, explanation in entries:
        assert fid in text and f'{json.dumps(f["path"])}:{f["line"]}' in text
        assert explanation == load_guidance()[r["id"]]
    for r in report["rules"]:
        if r["status"] == "not_verified":
            assert r["id"] + " " + r["name"] in text
    assert "Do not fabricate evidence" in text

def test_same_master_prompt_used_in_all_formats(tmp_path, monkeypatch):
    import aftercompile.report as rendering
    real = rendering.render_pdf
    captured = {}
    def check_pdf(report, entries, intro, evidence_inputs, master):
        captured["master"] = master
        captured["entries"] = entries
        return real(report, entries, intro, evidence_inputs, master)
    monkeypatch.setattr(rendering, "render_pdf", check_pdf)
    report = audit()
    generate(report, tmp_path)
    master = (tmp_path / "master_fix_prompt.md").read_text(encoding="utf-8")
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert master == "# Master remediation prompt\n\n" + "\n\n".join(captured["master"]) + "\n"
    assert html.index('id="master-prompt"') > html.index('id="coverage"')
    for fid, r, f, explanation in captured["entries"]:
        assert fid in master and fid in html and fid in md
        assert explanation in md
    assert "Explanation:" in html and "Suggested fix:" in html
    assert "In simple English" not in html and "In simple English" not in md
    assert (tmp_path / "report.pdf").read_bytes().startswith(b"%PDF-")

def test_empty_audit_still_has_master_prompt(tmp_path):
    report = scan(Snapshot({}, set()))
    for rule in report["rules"]:
        rule["findings"] = []
        if rule["status"] == "needs_review":
            rule["status"] = "not_verified"
    report["finding_count"] = 0
    report["summary"] = {status: sum(r["status"] == status for r in report["rules"]) for status in report["summary"]}
    generate(report, tmp_path)
    master = (tmp_path / "master_fix_prompt.md").read_text(encoding="utf-8")
    assert "No findings were reported" in master
    assert "UNVERIFIED CHECKLIST" in master


def test_grouping_preserves_all_finding_ids():
    from aftercompile.report_design import group_findings, severity_counts
    entries = finding_entries(audit())
    groups = group_findings(entries)
    assert sorted(fid for _, _, _, locations in groups for fid, _, _ in locations) == sorted(fid for fid, _, _, _ in entries)
    assert sum(n for _, n in severity_counts(entries)) == len(entries)
    assert any(len(locations) > 1 for _, _, _, locations in groups)

def test_severity_labels_and_collapsible_evidence(tmp_path):
    generate(audit(), tmp_path)
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert 'class="severity"' in html and 'class="severity-grid"' in html
    assert 'Evidence &amp; affected locations' in html
    assert "CRITICAL" in html or "Critical" in html
