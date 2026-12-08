import json
import zipfile
import pytest
from aftercompile.cli import main
from aftercompile.source import load
from aftercompile.outputs import REPORT_NAMES

def test_default_directory_and_repeat(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("print(1)")
    assert main(["scan", str(project), "--no-open"]) == 0
    out = project / "aftercompile"
    assert {p.name for p in out.iterdir()} == REPORT_NAMES
    before = (out / "report.json").read_bytes()
    assert (out / "report.pdf").read_bytes().startswith(b"%PDF-")
    assert main(["scan", str(project), "--no-open"]) == 0
    assert (out / "report.json").read_bytes() == before
    assert (out / "run-0002" / "report.pdf").is_file()
    assert set(load(project).files) == {"app.py"}

def test_default_zip(tmp_path):
    archive = tmp_path / "demo.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("app.py", "print(1)")
    assert main(["scan", str(archive), "--no-open"]) == 0
    assert (tmp_path / "aftercompile" / "report.pdf").is_file()

def test_real_package_not_excluded(tmp_path):
    package = tmp_path / "aftercompile"
    package.mkdir()
    (package / "__init__.py").write_text("x=1")
    assert "aftercompile/__init__.py" in load(tmp_path).files
    assert main(["scan", str(tmp_path), "--no-open"]) == 2
    assert not (package / "report.json").exists()
    assert main(["scan", str(tmp_path), "-o", str(tmp_path / "custom"), "--no-open"]) == 0

def test_other_source_preserved_in_report_directory(tmp_path):
    (tmp_path / "app.py").write_text("x=1")
    assert main(["scan", str(tmp_path), "--no-open"]) == 0
    (tmp_path / "aftercompile" / "actual.py").write_text("x=2")
    assert "aftercompile/actual.py" in load(tmp_path).files

def test_zip_report_artifacts_skipped(tmp_path):
    archive = tmp_path / "demo.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("project/app.py", "x=1")
        for name in REPORT_NAMES:
            z.writestr("project/aftercompile/" + name, "old report")
        z.writestr("project/aftercompile/actual.py", "x=2")
    assert set(load(archive).files) == {"app.py", "aftercompile/actual.py"}

def test_pdf_untrusted_path(tmp_path):
    from aftercompile.engine import scan
    from aftercompile.source import Snapshot
    from aftercompile.report import generate
    path = 'unicode-\u6d4b\u8bd5-<img>.py'
    report = scan(Snapshot({path: "eval(value)"}, {path}))
    generate(report, tmp_path)
    assert (tmp_path / "report.pdf").read_bytes().startswith(b"%PDF-")
    assert json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))["finding_count"] > 0
