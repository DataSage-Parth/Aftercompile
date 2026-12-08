"""Conservative report-based release gate; no unsupported rule becomes a pass."""
def assess(report):
    rules = report.get("rules")
    if not isinstance(rules, list) or len(rules) != 194 or len({r["id"] for r in rules}) != 194:
        raise ValueError("Expected complete 194-rule catalogue")
    states = {"needs_review":0,"no_issue_detected":0,"no_signal":0,"not_verified":0}
    for rule in rules:
        states[rule["status"]] += 1
    blockers = []
    if report.get("files_skipped") != 0:
        blockers.append("Some supported source files were skipped or skip count is unknown.")
    if states["needs_review"]:
        blockers.append("Review reported findings.")
    if states["not_verified"]:
        blockers.append("Collect evidence for unverified rules, or document and validate non-applicability.")
    if states["no_signal"]:
        blockers.append("Heuristic no-signal results do not establish full verification.")
    return {"schema_version":1,"status":"not_ready" if blockers else "static_review_only",
            "counts":states,"blockers":blockers,
            "limitations":"This gate is not a certification. It cannot validate runtime behavior, rule applicability, external evidence or test results from an audit JSON alone."}
