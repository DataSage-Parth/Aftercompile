"""Explicit acceptance criteria evaluated against static source evidence."""
import json
from pathlib import Path, PurePosixPath
from .architecture import build_architecture
from .source import safe_name

KINDS = {"file", "route", "model", "api_connection", "manual"}
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

def require_string(item, field):
    value = item.get(field)
    if not isinstance(value, str) or not value.strip() or len(value) > 500:
        raise ValueError("Invalid criterion field: " + field)
    return value

def validate(spec):
    if not isinstance(spec, dict) or spec.get("schema_version") != 1:
        raise ValueError("Expected requirements schema version 1")
    criteria = spec.get("criteria")
    if not isinstance(criteria, list) or not 1 <= len(criteria) <= 500:
        raise ValueError("Provide between 1 and 500 criteria")
    seen = set()
    for item in criteria:
        if not isinstance(item, dict):
            raise ValueError("Invalid criterion")
        identifier = require_string(item, "id")
        require_string(item, "description")
        kind = require_string(item, "kind")
        if identifier in seen or kind not in KINDS:
            raise ValueError("Duplicate criterion ID or unsupported kind")
        seen.add(identifier)
        if kind == "file":
            path = require_string(item, "path")
            if not safe_name(path) or str(PurePosixPath(path)) != path:
                raise ValueError("Invalid relative path")
        elif kind in {"route", "api_connection"}:
            if not require_string(item, "path").startswith("/"):
                raise ValueError("Expected absolute API path")
            if require_string(item, "method") not in METHODS:
                raise ValueError("Unsupported HTTP method")
        elif kind == "model":
            require_string(item, "name")
    return criteria

def node_evidence(node):
    return {"kind": node["kind"], "file": node["file"], "line": node["line"]}

def evaluate_route(item, graph):
    matches = [n for n in graph["nodes"] if n["kind"] == "route"
               and n["name"] == item["path"] and item["method"] in n["methods"]]
    if matches:
        return "evidence_found", [node_evidence(n) for n in matches]
    if graph["route_inventory_complete_for_supported_subset"]:
        return "evidence_missing", []
    return "not_verified", []

def evaluate_connection(item, graph):
    nodes = {n["id"]: n for n in graph["nodes"]}
    matches = []
    for edge in graph["edges"]:
        if edge["kind"] != "path_candidate" or edge.get("method_compatible") is not True:
            continue
        request, route = nodes[edge["source"]], nodes[edge["target"]]
        if request["name"] == item["path"] and request["method"] == item["method"]:
            matches.extend([node_evidence(request), node_evidence(route)])
    return ("evidence_found", matches) if matches else ("not_verified", [])

def evaluate(item, snapshot, graph):
    kind = item["kind"]
    if kind == "manual":
        return "not_verified", []
    if kind == "file":
        if item["path"] in snapshot.names:
            return "evidence_found", [{"kind": "file", "file": item["path"]}]
        return ("not_verified" if snapshot.skipped else "evidence_missing"), []
    if kind == "route":
        return evaluate_route(item, graph)
    if kind == "api_connection":
        return evaluate_connection(item, graph)
    matches = [node_evidence(n) for n in graph["nodes"] if n["kind"] == "model" and n["name"] == item["name"]]
    return ("evidence_found", matches) if matches else ("not_verified", [])

def verify_requirements(snapshot, spec):
    criteria = validate(spec)
    graph = build_architecture(snapshot)
    results = []
    for item in criteria:
        status, evidence = evaluate(item, snapshot, graph)
        results.append({"id": item["id"], "description": item["description"],
                        "kind": item["kind"], "status": status, "evidence": evidence})
    summary = {status: sum(r["status"] == status for r in results)
               for status in ("evidence_found", "evidence_missing", "not_verified")}
    return {"schema_version": 1, "summary": summary, "criteria": results,
            "limitations": "Static evidence only. Evidence found does not establish correct runtime behavior. Missing evidence refers only to supported static inventory. Manual and unresolved criteria require additional verification."}

def load_spec(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("Requirements file exceeds 1 MiB")
    return json.loads(raw.decode("utf-8-sig"))

def write_requirements(report, output):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    with (out / "requirements-report.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, ensure_ascii=True)
        stream.write("\n")
