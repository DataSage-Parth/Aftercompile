"""Narrow AST-based security signals; no source execution or credential output."""
import ast
from .access import scan_access
from .config_checks import scan_config_call
from .flow import scan_flow

REQUEST_FIELDS = {"args", "form", "values", "headers", "cookies", "json", "get_json", "get_data"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request", "stream"}
PASSWORD_FIELDS = {"password", "passwd", "password_hash"}

def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""

def flask_names(tree):
    requests, redirects = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "flask":
            for item in node.names:
                if item.name == "request":
                    requests.add(item.asname or item.name)
                if item.name == "redirect":
                    redirects.add(item.asname or item.name)
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == "flask":
                    name = item.asname or item.name
                    requests.add(name + ".request")
                    redirects.add(name + ".redirect")
    return requests, redirects

def direct_request(node, requests):
    """Only direct request access, not arbitrary transformations or calls."""
    if isinstance(node, ast.Subscript):
        return direct_request(node.value, requests)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "get":
            return direct_request(node.func.value, requests)
        return direct_request(node.func, requests)
    if isinstance(node, ast.Attribute):
        return dotted(node.value) in requests and node.attr in REQUEST_FIELDS
    return False

def argument(call, index, keyword):
    if len(call.args) > index:
        return call.args[index]
    return next((k.value for k in call.keywords if k.arg == keyword), None)

def config_key(target):
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
        if isinstance(target.slice.value, str):
            return target.slice.value
    return ""

def scan_assignment(path, node, requests, evaluated, add):
    if isinstance(node, ast.Assign):
        targets, value = node.targets, node.value
    elif isinstance(node, ast.AnnAssign):
        targets, value = [node.target], node.value
    else:
        return
    for target in targets:
        key = config_key(target)
        if key == "WTF_CSRF_ENABLED" and isinstance(value, ast.Constant):
            evaluated.add("S26")
            if value.value is False:
                add("S26", path, node.lineno, "high", "Explicit CSRF protection disablement.", "Enable CSRF protection for cookie-authenticated state-changing requests; test the existing authentication model.")
        if isinstance(target, ast.Attribute) and key.lower() in PASSWORD_FIELDS and requests:
            evaluated.add("S01")
            if direct_request(value, requests):
                add("S01", path, node.lineno, "high", "Request data assigned directly to a password field; persistence and model setters require review.", "Use an established password hashing function before storage; verify model setters and add registration tests.")

def scan_jwt(path, node, evaluated, add):
    if dotted(node.func) != "jwt.encode":
        return
    payload = argument(node, 0, "payload")
    if not isinstance(payload, ast.Dict) or any(k is None for k in payload.keys):
        return
    if not all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in payload.keys):
        return
    evaluated.add("S07")
    keys = {k.value for k in payload.keys}
    if "exp" not in keys:
        add("S07", path, node.lineno, "high", "Literal JWT payload has no expiration claim.", "Add a bounded expiration claim and enforce expiration when verifying tokens; test expired tokens.")

def scan_request_call(path, node, requests, redirects, evaluated, add):
    if not requests:
        return
    name = dotted(node.func)
    root, _, method = name.rpartition(".")
    if root in {"requests", "httpx"} and method in HTTP_METHODS:
        index = 1 if method == "request" else 0
        evaluated.add("S27")
        if direct_request(argument(node, index, "url"), requests):
            add("S27", path, node.lineno, "high", "Request-controlled URL passed directly to an outbound HTTP client.", "Use an explicit destination allowlist and validate resolved destinations and redirects.")
    if name in {"open", "io.open", "os.remove", "os.unlink", "flask.send_file", "send_file"}:
        evaluated.add("S29")
        if direct_request(argument(node, 0, "file"), requests) or direct_request(argument(node, 0, "path"), requests) or direct_request(argument(node, 0, "path_or_file"), requests):
            add("S29", path, node.lineno, "high", "Request-controlled path passed directly to a file operation.", "Resolve paths under an approved directory and enforce containment and authorization.")
    if name in redirects:
        evaluated.add("S31")
        if direct_request(argument(node, 0, "location"), requests):
            add("S31", path, node.lineno, "medium", "Redirect destination comes directly from request data.", "Allow only approved internal destinations or explicitly allowlisted external origins.")
    if name in {"User", "Account", "models.User", "models.Account"}:
        for keyword in node.keywords:
            if keyword.arg in PASSWORD_FIELDS:
                evaluated.add("S01")
                if direct_request(keyword.value, requests):
                    add("S01", path, node.lineno, "high", "Request data passed directly to a password field; constructor and persistence require review.", "Hash passwords before persistence and verify the model does not store plaintext.")
    if isinstance(node.func, ast.Attribute) and node.func.attr == "save":
        receiver = dotted(node.func.value)
        destination = argument(node, 0, "dst")
        if receiver and isinstance(destination, ast.Attribute) and destination.attr == "filename" and dotted(destination.value) == receiver:
            evaluated.add("S30")
            add("S30", path, node.lineno, "high", "Object saved using its own filename; uploaded filename trust and destination require review.", "Use server-generated filenames, validate upload type and size, and store files outside executable or public paths.")

def scan_security(path, tree, evaluated, add):
    requests, redirects = flask_names(tree)
    scan_access(path, tree, requests, direct_request, evaluated, add)
    scan_flow(path, tree, requests, direct_request, evaluated, add)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            scan_assignment(path, node, requests, evaluated, add)
        elif isinstance(node, ast.Call):
            scan_jwt(path, node, evaluated, add)
            scan_config_call(path, node, evaluated, add)
            scan_request_call(path, node, requests, redirects, evaluated, add)
