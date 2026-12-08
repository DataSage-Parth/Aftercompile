import base64
import hashlib
import json
import shutil
import subprocess
from html.parser import HTMLParser
import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot
from aftercompile.report import generate
from aftercompile.report_clipboard import COPY_SCRIPT


class ReportParts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
        self.in_script = False
        self.in_prompt = False
        self.prompt = ""
        self.csp = ""
        self.buttons = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            assert not attrs
            self.scripts.append("")
            self.in_script = True
        if tag == "pre" and attrs.get("id") == "master-text":
            self.in_prompt = True
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy":
            self.csp = attrs["content"]
        if tag == "button":
            self.buttons.append(attrs)

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False
        if tag == "pre":
            self.in_prompt = False

    def handle_data(self, data):
        if self.in_script:
            self.scripts[-1] += data
        if self.in_prompt:
            self.prompt += data


def test_exact_prompt_and_restricted_script(tmp_path):
    path = 'bad</script><img src=x onerror=alert(1)>.py'
    generate(scan(Snapshot({path: "eval(value)"}, {path})), tmp_path)
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    parts = ReportParts()
    parts.feed(html)
    assert parts.prompt == (tmp_path / "master_fix_prompt.md").read_text(encoding="utf-8")
    assert parts.scripts == [COPY_SCRIPT]
    digest = base64.b64encode(hashlib.sha256(COPY_SCRIPT.encode()).digest()).decode()
    assert "script-src 'sha256-" + digest + "'" in parts.csp
    assert "default-src 'none'" in parts.csp
    assert parts.buttons == [{"class": "copy-master", "id": "copy-master", "type": "button", "disabled": None}]
    assert html.index('id="copy-master"') > html.index('href="report.pdf"')
    assert '<img src=x' not in html


@pytest.mark.parametrize("mode", ["clipboard", "denied", "legacy", "blocked"])
def test_clipboard_branches(mode):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required for JavaScript behavior checks")
    harness = r"""
const assert = require("node:assert/strict");
const vm = require("node:vm");
const input = JSON.parse(process.argv[1]);
const prompt = {textContent: "full prompt\nwith all findings & <text>"};
let copied = "", callback, selected = false, legacyCalls = 0;
const button = {disabled: true, addEventListener: (event, fn) => {
    assert.equal(event, "click"); callback = fn;
}};
const status = {textContent: ""};
const selection = {removeAllRanges: () => {selected = false;},
                   addRange: () => {selected = true;}};
const clipboard = input.mode === "clipboard" ? {writeText: async text => {copied = text;}} :
    input.mode === "denied" ? {writeText: async () => {throw new Error("denied");}} : undefined;
const document = {
  getElementById: id => ({"copy-master": button, "master-text": prompt, "copy-status": status})[id],
  createRange: () => ({selectNodeContents: el => assert.equal(el, prompt)}),
  execCommand: command => {
    assert.equal(command, "copy"); assert.equal(selected, true); legacyCalls++;
    if (input.mode === "blocked") return false;
    copied = prompt.textContent; return true;
  }
};
vm.runInNewContext(input.script, {document, navigator: {clipboard},
                                  window: {getSelection: () => selection}});
(async () => {
    assert.equal(button.disabled, false);
    assert.equal(copied, "");
    await callback();
    assert.equal(button.disabled, false);
    if (input.mode === "blocked") {
      assert.equal(copied, ""); assert.equal(selected, true);
      assert.match(status.textContent, /Automatic copy unavailable/);
    } else {
      assert.equal(copied, prompt.textContent);
      assert.equal(status.textContent, "Master prompt copied.");
    }
    assert.equal(legacyCalls, input.mode === "clipboard" ? 0 : 1);
})().catch(error => {console.error(error); process.exitCode = 1;});
"""
    subprocess.run([node, "-e", harness, json.dumps({"mode": mode, "script": COPY_SCRIPT})],
                   check=True, capture_output=True, text=True, timeout=15)
