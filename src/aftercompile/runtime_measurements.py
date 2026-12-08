"""Compare imported runtime measurements to explicit user-defined budgets."""
import math
from datetime import date
from .source import safe_name

METRICS = {
    "repeat_cacheable_reads": ("P06", "Repeated operations classified as cacheable exceed the supplied budget.", "Verify cacheability, authorization and freshness requirements before caching."),
    "retained_memory_growth_bytes": ("P11", "Reported retained memory growth under the measured workload exceeds the supplied budget.", "Repeat controlled measurements and profile retained allocations; growth alone does not establish a memory leak."),
    "renders_per_interaction": ("P19", "Reported component render count per interaction exceeds the supplied budget.", "Profile rendering and verify that any optimization preserves UI correctness."),
    "client_cpu_ms": ("P22", "Reported client CPU time per measured interaction exceeds the supplied budget.", "Profile representative devices and reduce unnecessary client work."),
    "unused_asset_bytes": ("P24", "Reported unused asset bytes exceed the supplied budget for the measured scenarios.", "Check coverage across representative routes and avoid removing code needed by unmeasured interactions."),
    "serverless_invocations": ("P26", "Reported serverless invocations exceed the supplied workload budget.", "Check invocation triggers, workload volume and billing assumptions before optimizing."),
    "static_eligible_ssr_requests": ("P27", "Reported server-rendered requests classified as static-eligible exceed the supplied budget.", "Confirm personalization, freshness and access requirements before changing rendering strategy."),
}

def number(value):
    return type(value) in (int, float) and 0 <= value <= 10**15 and math.isfinite(value)

def validate(data, names):
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("Expected runtime measurement schema version 1")
    stamp = data.get("as_of")
    if not isinstance(stamp, str):
        raise ValueError("Measurement date required")
    date.fromisoformat(stamp)
    rows = data.get("measurements")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 2000:
        raise ValueError("Provide 1 to 2000 measurements")
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid measurement")
        metric, path = row.get("metric"), row.get("path")
        if not isinstance(metric, str) or metric not in METRICS:
            raise ValueError("Unsupported measurement")
        if not isinstance(path, str) or not safe_name(path) or path not in names:
            raise ValueError("Measurement path must exist in supplied inventory")
        if (metric, path) in seen:
            raise ValueError("Duplicate metric for path")
        seen.add((metric, path))
        if not number(row.get("observed")) or not number(row.get("budget")):
            raise ValueError("Measurement and budget must be finite nonnegative numbers")
    return stamp, rows

def compare_measurements(snapshot, data, evaluated, add):
    stamp, rows = validate(data, snapshot.names)
    breaches = 0
    for row in rows:
        rid, message, fix = METRICS[row["metric"]]
        evaluated.add(rid)
        if row["observed"] > row["budget"]:
            breaches += 1
            add(rid, row["path"], 1, "medium", message, fix, "medium", "imported_measurement")
    return {
        "as_of": stamp,
        "measurement_count": len(rows),
        "budget_breaches": breaches,
        "limitations": "User-supplied observations and thresholds only. Workload comparability, measurement accuracy, classification, representativeness and budget suitability are not independently verified. A result below budget does not establish absence of the underlying issue.",
    }
