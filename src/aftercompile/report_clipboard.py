"""Fixed local clipboard control. No project data is interpolated into JavaScript."""
import base64
import hashlib

COPY_SCRIPT = """(function () {
  "use strict";
  const button = document.getElementById("copy-master");
  const prompt = document.getElementById("master-text");
  const status = document.getElementById("copy-status");
  function selectPrompt() {
    const selection = window.getSelection();
    if (!selection) return false;
    const range = document.createRange();
    range.selectNodeContents(prompt);
    selection.removeAllRanges();
    selection.addRange(range);
    return true;
  }
  button.disabled = false;
  button.addEventListener("click", async function () {
    button.disabled = true;
    status.textContent = "";
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(prompt.textContent);
        status.textContent = "Master prompt copied.";
        return;
      }
    } catch (error) {
      // Local file clipboard permissions differ by browser.
    } finally {
      button.disabled = false;
    }
    try {
      if (selectPrompt() && document.execCommand("copy")) {
        window.getSelection().removeAllRanges();
        status.textContent = "Master prompt copied.";
        return;
      }
    } catch (error) {
      // Keep the text available for manual copying.
    }
    try { selectPrompt(); } catch (error) {}
    status.textContent = "Automatic copy unavailable. Press Ctrl+C (Cmd+C on Mac) if the prompt is selected, or open master_fix_prompt.md.";
  });
}());"""

def script_hash():
    digest = hashlib.sha256(COPY_SCRIPT.encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")
