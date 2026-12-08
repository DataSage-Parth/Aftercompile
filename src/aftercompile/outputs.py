"""Default report locations and narrowly scoped generated artifact detection."""
from pathlib import Path

REPORT_NAMES = frozenset({"report.html", "report.pdf", "report.json", "report.md", "master_fix_prompt.md"})
SIGNATURE = frozenset({"report.html", "report.json", "report.md", "master_fix_prompt.md"})

def default_output(target):
    target = Path(target)
    base = (target if target.is_dir() else target.parent) / "aftercompile"
    if base.is_symlink() or (base.exists() and not base.is_dir()):
        raise FileExistsError("Default output conflicts with an existing path; use --output")
    if not base.exists():
        return base
    children = {p.name for p in base.iterdir()}
    if not children:
        return base
    if not SIGNATURE <= children or any((base / name).is_symlink() for name in SIGNATURE):
        raise FileExistsError("Default output conflicts with an existing folder; use --output")
    for index in range(2, 10000):
        candidate = base / f"run-{index:04d}"
        if not candidate.exists() and not candidate.is_symlink():
            return candidate
    raise FileExistsError("Report history limit reached; use --output")
