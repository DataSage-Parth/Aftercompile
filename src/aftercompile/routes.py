"""Conservative cross-file checks for literal Flask routes and JS API calls."""
import ast
from dataclasses import dataclass
from pathlib import PurePosixPath
import re

VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue"}
API_PATH = re.compile(r"/api(?:/[A-Za-z0-9_./~-]+)+/?$")
TOKEN = re.compile(r'''//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|[A-Za-z_$][\w$]*|[^\s]''')
PARAMETER = re.compile(r"<(?:(\w+):)?(\w+)>")

@dataclass(frozen=True)
class Route:
    path: str
    methods: frozenset
    file: str
    line: int

def literal(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None

def keyword(call, key):
    return next((x.value for x in call.keywords if x.arg == key), None)

def callee(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""

def flask_apps(tree):
    constructors = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "flask":
            constructors.update(x.asname or x.name for x in node.names if x.name == "Flask")
        elif isinstance(node, ast.Import) and any(x.name == "flask" for x in node.names):
            constructors.add("Flask")
    apps = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if callee(node.value.func) in constructors:
                apps.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return apps

def route_methods(call):
    kind = call.func.attr
    if kind in VERBS:
        return frozenset({kind.upper()})
    methods = keyword(call, "methods")
    if methods is None:
        return frozenset({"GET"})
    if not isinstance(methods, (ast.List, ast.Tuple, ast.Set)):
        return None
    values = [literal(n) for n in methods.elts]
    if not values or any(v is None or v.lower() not in VERBS for v in values):
        return None
    return frozenset(v.upper() for v in values)

def app_routes(path, tree, apps):
    routes = []
    unresolved = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and callee(node.func) in {"register_blueprint", "add_url_rule", "add_resource", "register", "include_router"}:
            unresolved = True
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            func = decorator.func
            if func.attr not in VERBS | {"route"}:
                continue
            if not isinstance(func.value, ast.Name) or func.value.id not in apps:
                unresolved = True
                continue
            url = literal(decorator.args[0]) if decorator.args else literal(keyword(decorator, "rule"))
            methods = route_methods(decorator)
            if url is None or methods is None:
                unresolved = True
                continue
            if url.startswith("/"):
                routes.append(Route(url, methods, path, decorator.lineno))
    return routes, unresolved

def collect_routes(source):
    routes, app_count, unresolved = [], 0, False
    for path, text in source.items():
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            unresolved = True
            continue
        apps = flask_apps(tree)
        app_count += len(apps)
        found, uncertain = app_routes(path, tree, apps)
        routes.extend(found)
        unresolved |= uncertain
    return routes, app_count == 1 and not unresolved

def route_matches(pattern, path):
    parts, start = [], 0
    converters = {"int": r"[0-9]+", "float": r"[0-9]+(?:\.[0-9]+)?", "path": r".+", "string": r"[^/]+", "uuid": r"[0-9a-fA-F-]{36}"}
    for match in PARAMETER.finditer(pattern):
        parts.append(re.escape(pattern[start:match.start()]))
        converter = match.group(1) or "string"
        if converter not in converters:
            return None
        parts.append(converters[converter])
        start = match.end()
    parts.append(re.escape(pattern[start:]))
    if "<" in pattern[start:] or ">" in pattern[start:]:
        return None
    return re.fullmatch("".join(parts), path) is not None

def js_tokens(text):
    return [(m.group(), m.start()) for m in TOKEN.finditer(text) if not m.group().startswith(("//", "/*"))]

def js_path(token):
    if len(token) < 2 or token[0] not in {"'", '"'} or token[-1] != token[0]:
        return None
    value = token[1:-1].split("?", 1)[0]
    if API_PATH.fullmatch(value):
        return value
    return None

def fetch_method(tokens, start):
    # Only a literal method or a simple one-argument fetch is resolved.
    if start >= len(tokens):
        return None
    if tokens[start] == ")":
        return "GET"
    if tokens[start:start+2] != [",", "{"]:
        return None
    depth = 0
    for i in range(start+1, min(start+80, len(tokens))):
        token = tokens[i]
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
            if depth == 0:
                return None
        if depth == 1 and token in {"method", "'method'", '"method"'} and tokens[i+1:i+2] == [":"]:
            value = tokens[i+2:i+3]
            if value and value[0][0:1] in {"'", '"'} and value[0][1:-1].lower() in VERBS:
                return value[0][1:-1].upper()
            return None
    return None

def request_calls(text):
    pairs = js_tokens(text)
    tokens = [token for token, _ in pairs]
    for i, token in enumerate(tokens):
        if token == "fetch" and tokens[i+1:i+2] == ["("] and (i == 0 or tokens[i-1] != "."):
            arg = i+2
            method = fetch_method(tokens, arg+1)
        elif token == "axios" and tokens[i+1:i+2] == ["."] and tokens[i+3:i+4] == ["("] and tokens[i+2].lower() in VERBS:
            arg = i+4
            method = tokens[i+2].upper()
        else:
            continue
        if arg < len(tokens) and (path := js_path(tokens[arg])) is not None:
            yield path, method, text.count("\n", 0, pairs[i][1])+1

def scan_client(path, text, routes, complete, evaluated, add):
    for url, method, line in request_calls(text):
        matches = [(r, route_matches(r.path, url)) for r in routes]
        candidates = [r for r, matched in matches if matched]
        if candidates and method is not None and complete:
            evaluated.add("F06")
            allowed = set().union(*(r.methods for r in candidates))
            if method not in allowed and not (method == "HEAD" and "GET" in allowed) and method != "OPTIONS":
                add("F06", path, line, "medium", "Literal client request method differs from recognized backend route methods.", "Align the HTTP method with the intended route and test the request end to end.")
        if complete and not any(matched is None for _, matched in matches):
            evaluated.update({"F04", "F05", "V02"})
            if not candidates:
                add("F05", path, line, "medium", "Literal client API path has no matching route in the supported Flask route inventory.", "Verify route registration, reverse proxies and the intended API contract before changing client or server.", "low")

def scan_routes(source, skipped, evaluated, add):
    routes, complete = collect_routes(source)
    if not routes:
        return
    for path, text in source.items():
        if PurePosixPath(path).suffix.lower() in JS:
            scan_client(path, text, routes, complete and not skipped, evaluated, add)
