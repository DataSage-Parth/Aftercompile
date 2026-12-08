"""Deterministic synthetic positive/negative fixtures, not a real-world accuracy claim."""
from time import perf_counter
from .source import Snapshot

CASES = (
    ("S35", "app.py", "eval(value)", "print(value)"),
    ("S41", "app.py", "app.run(debug=True)", "app.run(debug=False)"),
    ("S26", "app.py", 'app.config["WTF_CSRF_ENABLED"] = False', 'app.config["WTF_CSRF_ENABLED"] = True'),
    ("S07", "app.py", 'jwt.encode({"sub": "user"}, key)', 'jwt.encode({"sub": "user", "exp": expiry}, key)'),
    ("S31", "app.py", 'from flask import request, redirect\nredirect(request.args["next"])', 'from flask import redirect\nredirect("/")'),
    ("S27", "app.py", 'from flask import request\nimport requests\nurl = request.args["url"]\nrequests.get(url, timeout=5)', 'import requests\nrequests.get("https://example.invalid", timeout=5)'),
    ("P14", "app.py", "User.query.all()", "User.query.limit(10).all()"),
    ("P01", "app.py", "for uid in ids:\n    User.query.filter_by(id=uid).first()", "for user in User.query.all():\n    print(user)"),
    ("P13", "app.py", "requests.get(url)", "requests.get(url, timeout=5)"),
    ("C04", "app.py", "def f():\n    return 1\n    print(2)", "def f():\n    print(2)\n    return 1"),
    ("U05", "index.html", '<input id="email">', '<label for="email">Email</label><input id="email">'),
    ("U07", "index.html", "<button></button>", "<button>Save</button>"),
    ("V10", "app.py", '@app.post("/api/items")\ndef create():\n    return {"success": True}', '@app.post("/api/items")\ndef create():\n    save()\n    return {"success": True}'),
    ("V18", "app.py", "def f():\n    try:\n        work()\n    except Exception:\n        return []", "def f():\n    try:\n        work()\n    except Exception:\n        raise"),
    ("F22", "app.py", "from datetime import datetime\ndatetime.utcnow()", "from datetime import datetime, timezone\ndatetime.now(timezone.utc)"),
    ("S37", "app.py", 'app.config["MAX_CONTENT_LENGTH"] = None', 'app.config["MAX_CONTENT_LENGTH"] = 1048576'),
    ("D02", ".env.local", "DEMO=1", "DEMO=1"),
)

def fixture(rule, path, source, positive):
    files = {path: source}
    if rule == "D02" and not positive:
        files[".env.example"] = "DEMO=example"
    return Snapshot(files, set(files))

def run_benchmark():
    from .engine import scan
    rows = []
    started = perf_counter()
    for rule, path, unsafe, safe in CASES:
        for positive, source in ((True, unsafe), (False, safe)):
            report = scan(fixture(rule, path, source, positive))
            found = next(r for r in report["rules"] if r["id"] == rule)
            rows.append({"rule": rule, "expected": positive, "detected": bool(found["findings"]), "status": found["status"]})
    counts = {"tp":0,"tn":0,"fp":0,"fn":0}
    for row in rows:
        key = ("tp" if row["detected"] else "fn") if row["expected"] else ("fp" if row["detected"] else "tn")
        counts[key] += 1
    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    return {"schema_version":1,"cases":len(rows),"target_rules":len(CASES),"counts":counts,
            "precision":tp/(tp+fp) if tp+fp else None,"recall":tp/(tp+fn) if tp+fn else None,
            "elapsed_seconds":perf_counter()-started,"results":rows,
            "limitations":"Synthetic targeted fixtures authored alongside detectors; only target-rule outcomes are scored. Not independent validation, whole-project accuracy, or coverage of all 194 rules."}
