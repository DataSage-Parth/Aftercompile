"""Bounded static signals for repeated and potentially expensive operations."""
import ast

LOOPS = (ast.For, ast.AsyncFor, ast.While, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "request", "head", "options"}

def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return base + "." + node.attr if base else ""
    return ""

def imported_clients(tree):
    clients = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            clients.update(i.asname or i.name for i in node.names if i.name in {"requests", "httpx"})
    return clients

def query_chain(call):
    parts = []
    node = call
    while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        parts.append(node.func.attr)
        node = node.func.value
    if isinstance(node, ast.Attribute):
        parts.append(node.attr)
    return parts

def is_query(call):
    chain = query_chain(call)
    if not chain:
        return False
    return "query" in chain and chain[0] in {"all", "first", "one", "one_or_none", "count", "get", "scalar"}

def is_http(call, clients):
    name = dotted(call.func)
    prefix, _, method = name.rpartition(".")
    return prefix in clients and method in HTTP_METHODS

def loop_calls(node):
    stack = list(node.body) if isinstance(node, (ast.For, ast.AsyncFor, ast.While)) else list(ast.iter_child_nodes(node))
    while stack:
        child = stack.pop()
        if isinstance(child, SCOPES):
            continue
        if isinstance(child, ast.Call):
            yield child
        stack.extend(ast.iter_child_nodes(child))

def review_loop(path, node, clients, evaluated, add):
    for call in loop_calls(node):
        if is_query(call):
            evaluated.add("P01")
            add("P01", path, call.lineno, "medium", "ORM query appears inside a loop; query count may grow with input size.", "Measure SQL query counts and consider bulk fetching or eager loading while preserving access controls.")
        if is_http(call, clients):
            evaluated.add("P10")
            add("P10", path, call.lineno, "medium", "Outbound HTTP request appears inside a loop; request count may scale with input size.", "Check whether batching, caching or bounded concurrency is suitable; measure request counts and costs.")

def review_query(path, call, evaluated, add):
    if not is_query(call):
        return
    chain = query_chain(call)
    if chain[0] != "all":
        return
    evaluated.add("P14")
    if not {"limit", "paginate", "slice"} & set(chain):
        add("P14", path, call.lineno, "medium", "ORM all() call has no visible limit in its query chain.", "Use pagination or bounded batches when result size is not guaranteed; measure query latency and memory.")

def review_repeated_http(path, node, clients, evaluated, add):
    seen = set()
    for stmt in node.body:
        value = stmt.value if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr)) else None
        if not isinstance(value, ast.Call) or not is_http(value, clients):
            seen.clear()
            continue
        if dotted(value.func).rsplit(".", 1)[-1] != "get":
            seen.clear()
            continue
        if not value.args or not isinstance(value.args[0], ast.Constant) or not isinstance(value.args[0].value, str):
            seen.clear()
            continue
        evaluated.add("P21")
        fingerprint = ast.dump(value, include_attributes=False)
        if fingerprint in seen:
            add("P21", path, value.lineno, "low", "Consecutive identical literal GET calls may duplicate network work.", "Verify whether fresh responses are required; otherwise reuse the first response or cache safely.")
        seen.add(fingerprint)

def scan_performance(path, tree, evaluated, add):
    clients = imported_clients(tree)
    for node in ast.walk(tree):
        if isinstance(node, LOOPS):
            review_loop(path, node, clients, evaluated, add)
        elif isinstance(node, ast.Call):
            review_query(path, node, evaluated, add)
        elif isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            review_repeated_http(path, node, clients, evaluated, add)
