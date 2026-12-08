import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot, load

CASES = [
    ("S09", "app.py", "RATELIMIT_ENABLED = False", "RATELIMIT_ENABLED = True"),
    ("S42", "settings.py", "SECURE_CONTENT_TYPE_NOSNIFF = False", "SECURE_CONTENT_TYPE_NOSNIFF = True"),
    ("D11", "app.py", "import logging\nlogging.disable(logging.CRITICAL)", "import logging\nlogging.basicConfig(level=logging.INFO)"),
    ("P30", "app.py", "client.responses.create(max_output_tokens=None)", "client.responses.create(max_output_tokens=200)"),
    ("P29", "app.py", "for row in rows:\n    client.responses.create(input=row)", "client.responses.create(input=rows)"),
    ("F02", "index.html", '<button type="button">Save</button>', '<button type="button" onclick="save()">Save</button>'),
    ("F08", "index.html", "<form novalidate></form>", "<form></form>"),
    ("U02", "index.html", '<div style="width: 1400px"></div>', '<div style="width: 1400px; max-width: 100%"></div>'),
    ("D07", ".env.production", "FLASK_ENV=development", "FLASK_ENV=production"),
    ("D16", "Procfile", "web: gunicorn app:app --reload", "web: gunicorn app:app"),
    ("D10", "app.py", 'from flask import Flask\napp = Flask(__name__)\n@app.get("/")\ndef index():\n    return "ok"', 'from flask import Flask\napp = Flask(__name__)\n@app.get("/healthz")\ndef health():\n    return "ok"'),
]
def result(rule, files, skipped=0):
    report = scan(Snapshot(files, set(files), skipped))
    return next(r for r in report["rules"] if r["id"] == rule)

@pytest.mark.parametrize("rule,path,bad,good", CASES)
@pytest.mark.parametrize("positive", [True, False])
def test_final_checks(rule,path,bad,good,positive):
    assert bool(result(rule,{path:bad if positive else good})["findings"]) is positive

def test_relative_import_missing():
    files = {"pkg/__init__.py":"", "pkg/app.py":"from .missing import value"}
    assert result("C18",files)["findings"]
    files["pkg/missing.py"] = "value = 1"
    assert not result("C18",files)["findings"]

def test_relative_import_skipped():
    files = {"pkg/__init__.py":"", "pkg/app.py":"from .missing import value"}
    assert not result("C18",files,1)["findings"]

def test_procfile_read(tmp_path):
    (tmp_path/"Procfile").write_text("web: gunicorn app:app --reload")
    assert "Procfile" in load(tmp_path).files
