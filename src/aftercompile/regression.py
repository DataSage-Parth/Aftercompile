"""Compare finding identities without relying exclusively on line positions."""
from collections import Counter, defaultdict
from hashlib import sha256
import re

SEVERITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}

def fingerprint(finding, source_line):
    explanation = re.sub(r"Request-derived value from line \d+", "Request-derived value", finding["explanation"])
    text = "\0".join((finding["rule_id"], finding["path"], explanation))
    return sha256(text.encode("utf-8")).hexdigest()

def grouped(report):
    groups = defaultdict(list)
    for rule in report["rules"]:
        for finding in rule["findings"]:
            key = finding.get("fingerprint") or (rule["id"], finding["path"], finding["line"])
            groups[key].append(finding)
    return groups

def ordered(items):
    return sorted(items, key=lambda f: (-SEVERITY.get(f["severity"], -1), f["line"]))

def comparable(before, after):
    versions = before.get("scanner_version"), after.get("scanner_version")
    return bool(versions[0] and versions[0] == versions[1]
                and before.get("files_skipped") == after.get("files_skipped") == 0)

def compare_reports(before, after):
    old, new = grouped(before), grouped(after)
    stable, added, removed, changed = [], [], [], []
    for key in sorted(set(old) | set(new), key=str):
        a, b = ordered(old.get(key, [])), ordered(new.get(key, []))
        for left, right in zip(a, b):
            item = {"before": left, "after": right}
            if left["severity"] != right["severity"]:
                changed.append(item)
            else:
                stable.append(item)
        removed.extend(a[len(b):])
        added.extend(b[len(a):])
    counts = Counter(f["severity"] for f in added)
    return {"schema_version": 1, "comparable_scanner_versions": comparable(before, after),
            "newly_reported": added, "no_longer_reported": removed,
            "persistent": stable, "severity_changes": changed,
            "new_high_or_critical": counts["high"] + counts["critical"],
            "limitations": "Disappearance is not proof of a fix. Fingerprints omit source text for privacy and tolerate line shifts, but identical rule/path/evidence signals may be indistinguishable and changed evidence may change identity. Old reports use rule/path/line fallback; rescan both inputs with the same scanner for comparison."}
