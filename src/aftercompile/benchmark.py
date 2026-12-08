"""Deterministic synthetic positive/negative fixtures, not a real-world accuracy claim."""
from time import perf_counter
from importlib.resources import files
import json
from .source import Snapshot

CASES = tuple(tuple(row) for row in json.loads(files("aftercompile").joinpath("benchmark_cases.json").read_text(encoding="utf-8")))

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
