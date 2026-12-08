"""Best-effort opening of generated local reports on desktop systems."""
import os
from pathlib import Path
import sys
import webbrowser


def desktop_available():
    if os.environ.get("CI", "").lower() in {"1", "true", "yes"}:
        return False
    if sys.platform.startswith(("linux", "freebsd", "openbsd", "netbsd")):
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


def open_report(output):
    """Open only the completed local HTML report, never a project-supplied URL."""
    if not desktop_available():
        return False
    try:
        path = Path(output) / "report.html"
        if not path.is_file() or path.is_symlink():
            return False
        return bool(webbrowser.open(path.resolve().as_uri(), new=2))
    except (OSError, RuntimeError, ValueError, webbrowser.Error):
        return False
