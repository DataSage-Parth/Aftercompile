from html.parser import HTMLParser
from pathlib import Path
import pytest
from aftercompile import cli, browser
from aftercompile.outputs import REPORT_NAMES


class Downloads(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and "download" in attrs:
            self.links.append(attrs)


@pytest.fixture
def project(tmp_path):
    p = tmp_path / "project with spaces"
    p.mkdir()
    (p / "app.py").write_text("app.run(debug=True)", encoding="utf-8")
    return p


def test_opens_only_after_all_reports_exist(project, monkeypatch):
    opened = []
    monkeypatch.setattr(browser, "desktop_available", lambda: True)
    def fake_open(url, new=0):
        folder = project / "aftercompile"
        assert all((folder / name).is_file() for name in REPORT_NAMES)
        assert (folder / "report.pdf").read_bytes().startswith(b"%PDF-")
        opened.append(url)
        return True
    monkeypatch.setattr(browser.webbrowser, "open", fake_open)
    assert cli.main(["scan", str(project)]) == 0
    assert opened == [(project / "aftercompile" / "report.html").resolve().as_uri()]
    assert cli.main(["scan", str(project)]) == 0
    assert opened[-1] == (project / "aftercompile" / "run-0002" / "report.html").resolve().as_uri()


def test_no_open_flag(project, monkeypatch):
    monkeypatch.setattr(cli, "open_report", lambda p: pytest.fail("Browser must not open"))
    assert cli.main(["scan", str(project), "--no-open"]) == 0


def test_headless_and_browser_failure(project, monkeypatch, capsys):
    monkeypatch.setattr(browser, "desktop_available", lambda: False)
    monkeypatch.setattr(browser.webbrowser, "open", lambda *a, **k: pytest.fail("Headless browser launch"))
    assert cli.main(["scan", str(project)]) == 0
    monkeypatch.setattr(browser, "desktop_available", lambda: True)
    def unavailable(*a, **k):
        raise OSError("browser unavailable")
    monkeypatch.setattr(browser.webbrowser, "open", unavailable)
    assert cli.main(["scan", str(project)]) == 0
    assert "Open manually:" in capsys.readouterr().out


def test_gate_exit_code_preserved(project, monkeypatch):
    opened = []
    monkeypatch.setattr(cli, "open_report", lambda p: opened.append(p) or True)
    assert cli.main(["scan", str(project), "--fail-on-high"]) == 1
    assert opened == [project / "aftercompile"]


def test_download_links_to_generated_pdf(project):
    assert cli.main(["scan", str(project), "--no-open"]) == 0
    folder = project / "aftercompile"
    html = (folder / "report.html").read_text(encoding="utf-8")
    parser = Downloads()
    parser.feed(html)
    assert parser.links == [{"class": "download-pdf", "href": "report.pdf", "download": "report.pdf"}]
    assert html.index('id="downloads"') > html.index('id="master-prompt"')
    assert (folder / parser.links[0]["href"]).read_bytes().startswith(b"%PDF-")
    from aftercompile.report_clipboard import COPY_SCRIPT
    assert html.count("<script>") == 1 and "<script>" + COPY_SCRIPT + "</script>" in html
