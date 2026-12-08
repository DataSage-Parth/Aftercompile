"""Static architecture inventory with explicit uncertainty; never imports the target."""
import ast
from hashlib import sha256
from html import escape
from pathlib import Path, PurePosixPath
import json
from .routes import JS, collect_routes, request_calls, route_matches

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
SCOPES = FUNCTIONS + (ast.ClassDef, ast.Lambda)
LIMIT = 2000

def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return prefix + "." + node.attr if prefix else ""
    return ""

def identifier(kind, path, line, name):
    return kind + ":" + sha256(f"{path}:{line}:{name}".encode()).hexdigest()[:20]

def entry(kind, path, line, name, **metadata):
    return {"id": identifier(kind, path, line, name), "kind": kind,
            "file": path, "line": line, "name": name, **metadata}

def parse_sources(source):
    trees, failures = {}, 0
    for path, text in sorted(source.items()):
        if not path.endswith(".py"):
            continue
        try:
            trees[path] = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            failures += 1
    return trees, failures

def model_nodes(trees):
    models = []
    for path, tree in trees.items():
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and any(dotted(base) in {"db.Model", "models.Model", "django.db.models.Model"} for base in node.bases):
                models.append(entry("model", path, node.lineno, node.name))
    return models

def scoped_nodes(node):
    stack = list(node.body)
    while stack:
        child = stack.pop()
        if isinstance(child, SCOPES):
            continue
        yield child
        stack.extend(ast.iter_child_nodes(child))

def function_nodes(trees):
    return {(path, decorator.lineno): node
            for path, tree in trees.items()
            for node in ast.walk(tree) if isinstance(node, FUNCTIONS)
            for decorator in node.decorator_list}

def model_references(function):
    for node in scoped_nodes(function):
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name.endswith(".query.all") or ".query." in name:
                yield name.split(".")[0], node.lineno
            elif isinstance(node.func, ast.Name):
                yield node.func.id, node.lineno
        elif isinstance(node, ast.Attribute) and node.attr == "query" and isinstance(node.value, ast.Name):
            yield node.value.id, node.lineno

def route_entries(routes):
    return [entry("route", r.file, r.line, r.path, methods=sorted(r.methods)) for r in sorted(routes, key=lambda r:(r.file,r.line,r.path))]

def client_entries(source):
    for path, text in sorted(source.items()):
        if PurePosixPath(path).suffix.lower() not in JS:
            continue
        for url, method, line in request_calls(text):
            yield entry("request", path, line, url, method=method)

def request_links(request, routes, complete):
    matches = [r for r in routes if route_matches(r["name"], request["name"]) is True]
    if not matches:
        request["status"] = "unmatched" if complete and all(route_matches(r["name"], request["name"]) is not None for r in routes) else "unresolved"
        return []
    request["status"] = "candidate"
    links = []
    for route in matches[:LIMIT]:
        method = request["method"]
        allowed = route["methods"]
        compatible = None if method is None else method in allowed or (method == "HEAD" and "GET" in allowed)
        if method == "OPTIONS":
            compatible = None
        links.append({"source": request["id"], "target": route["id"], "kind": "path_candidate", "method_compatible": compatible})
    return links

def route_model_links(routes, models, trees):
    functions = function_nodes(trees)
    links = []
    # Only same-file model references are associated to avoid guessing imports.
    local = {(m["file"], m["name"]): m for m in models}
    for route in routes:
        function = functions.get((route["file"], route["line"]))
        if function is None:
            continue
        for name, line in model_references(function):
            model = local.get((route["file"], name))
            if model:
                links.append({"source": route["id"], "target": model["id"], "kind": "local_model_reference", "line": line})
    return links

def unique(items, key):
    return list({key(item): item for item in items}.values())

def build_architecture(snapshot):
    source = {p:t for p,t in snapshot.files.items() if not {"tests", "examples"} & set(PurePosixPath(p).parts)}
    trees, failures = parse_sources(source)
    found, complete = collect_routes(source)
    routes = route_entries(found)
    models = model_nodes(trees)
    requests = unique(client_entries(source), lambda n:n["id"])
    truncated = len(routes) + len(models) + len(requests) > LIMIT
    routes = routes[:LIMIT]
    models = models[:max(0,LIMIT-len(routes))]
    requests = requests[:max(0,LIMIT-len(routes)-len(models))]
    complete = bool(complete and not snapshot.skipped and not failures and not truncated)
    links = []
    for request in requests:
        links.extend(request_links(request, routes, complete))
        if len(links) > LIMIT:
            truncated = True
            break
    links.extend(route_model_links(routes, models, trees))
    links = unique(links, lambda n:(n["source"],n["target"],n["kind"]))
    if len(links) > LIMIT:
        truncated = True
    return {"schema_version": 1, "route_inventory_complete_for_supported_subset": complete and not truncated, "truncated": truncated,
            "nodes": routes + models + requests, "edges": links[:LIMIT],
            "limitations": "Literal Flask routes and JS requests only; model references are same-file syntactic candidates, not confirmed database operations. Dynamic registrations, proxies, service calls and unresolved imports are not mapped."}

def render_html(graph):
    rows = []
    for node in graph["nodes"]:
        fields = [node["kind"], node["name"], node["file"], str(node["line"]), node.get("status", "")]
        rows.append("<tr>" + "".join("<td>"+escape(v)+"</td>" for v in fields) + "</tr>")
    by_id = {node["id"]: node for node in graph["nodes"]}
    edges = []
    for edge in graph["edges"]:
        fields = [by_id[edge["source"]]["name"], edge["kind"], by_id[edge["target"]]["name"], str(edge.get("method_compatible", "unknown"))]
        edges.append("<tr>"+"".join("<td>"+escape(v)+"</td>" for v in fields)+"</tr>")
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="description" content="Static application architecture inventory"><meta http-equiv="Content-Security-Policy" content="default-src &apos;none&apos;; style-src &apos;unsafe-inline&apos;; base-uri &apos;none&apos;"><title>Aftercompile architecture</title><style>body{font:16px/1.6 system-ui;margin:2rem auto;padding:1rem;max-width:72rem}table{border-collapse:collapse;width:100%;overflow-wrap:anywhere}th,td{text-align:left;padding:.5rem;border:1px solid #ccc}</style></head><body><main><h1>Architecture inventory</h1>'
            + "<p>"+escape(graph["limitations"])+"</p>"
            + f'<p>Nodes: {len(graph["nodes"])} · Edges: {len(graph["edges"])} · Truncated: {graph["truncated"]}</p>'
            + '<h2>Components</h2><table><thead><tr><th>Kind</th><th>Name</th><th>File</th><th>Line</th><th>Status</th></tr></thead><tbody>'+ "".join(rows) + '</tbody></table>'
            + '<h2>Candidate connections</h2><table><thead><tr><th>Source</th><th>Connection</th><th>Target</th><th>Method compatible</th></tr></thead><tbody>'+ "".join(edges) + '</tbody></table></main></body></html>')

def write_architecture(graph, output):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"architecture.json": json.dumps(graph, indent=2)+"\n", "architecture.html": render_html(graph)}
    if any((out/name).exists() or (out/name).is_symlink() for name in paths):
        raise FileExistsError("Choose a fresh architecture output directory")
    for name, content in paths.items():
        with (out/name).open("x", encoding="utf-8") as stream:
            stream.write(content)
