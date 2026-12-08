"""Presentation-only grouping and consistent severity styling."""
from collections import Counter

SEVERITIES = ("critical", "high", "medium", "low")
PALETTE = {
    "critical": ("#81233E", "#FAEDF1"),
    "high": ("#B42318", "#FDEEEB"),
    "medium": ("#87510B", "#FCF3E1"),
    "low": ("#255E85", "#EAF2F8"),
}
STATUS_LABELS = {
    "needs_review": "Needs review",
    "no_issue_detected": "No issue in narrow check",
    "no_signal": "No signal",
    "not_verified": "Not verified",
}

def group_findings(entries):
    groups = {}
    for fid, rule, finding, explanation in entries:
        key = (rule["id"], finding["severity"], finding["confidence"],
               finding.get("evidence_kind", "heuristic"), finding["explanation"],
               finding["remediation"])
        if key not in groups:
            groups[key] = (rule, finding, explanation, [])
        groups[key][3].append((fid, finding["path"], finding["line"]))
    return list(groups.values())

def severity_counts(entries):
    counts = Counter(f["severity"] for _, _, f, _ in entries)
    return [(level, counts[level]) for level in SEVERITIES]
