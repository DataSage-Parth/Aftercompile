"""Local straight-line request-to-operation evidence; no source execution."""
import ast

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
SCOPES = FUNCTIONS + (ast.ClassDef, ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
HTTP = {"get", "post", "put", "patch", "delete", "request", "head", "stream"}

def qualified(node, aliases):
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = qualified(node.value, aliases)
        return base + "." + node.attr if base else ""
    return ""

def import_aliases(tree):
    aliases = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                key = item.asname or item.name.split(".")[0]
                aliases[key] = item.name if item.asname else key
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for item in node.names:
                if item.name != "*":
                    aliases[item.asname or item.name] = node.module + "." + item.name
    return aliases

def origin(node, tracked, requests, direct_request):
    if direct_request(node, requests):
        return getattr(node, "lineno", 1)
    if isinstance(node, ast.Name):
        return tracked.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return origin(node.left, tracked, requests, direct_request) or origin(node.right, tracked, requests, direct_request)
    if isinstance(node, ast.JoinedStr):
        for item in node.values:
            if isinstance(item, ast.FormattedValue):
                source = origin(item.value, tracked, requests, direct_request)
                if source:
                    return source
    return None

def argument(call, index, *keys):
    if len(call.args) > index:
        return call.args[index]
    return next((item.value for item in call.keywords if item.arg in keys), None)

def sink(call, aliases):
    name = qualified(call.func, aliases)
    root, _, method = name.rpartition(".")
    if method == "execute":
        return "S24", argument(call, 0, "statement", "sql", "query"), "SQL execution", "Use parameterized statements and validate identifiers separately."
    if root in {"requests", "httpx"} and method in HTTP:
        return "S27", argument(call, 1 if method == "request" else 0, "url"), "outbound HTTP request", "Validate the destination against an approved allowlist and enforce redirect policy."
    if name in {"open", "builtins.open", "io.open", "os.unlink", "os.remove", "flask.send_file"}:
        return "S29", argument(call, 0, "file", "path", "path_or_file"), "filesystem operation", "Resolve paths under an approved directory and enforce containment and access policy."
    if name == "flask.redirect":
        return "S31", argument(call, 0, "location"), "redirect", "Restrict destinations to approved internal paths or explicitly trusted origins."
    if name == "flask.render_template_string":
        return "S33", argument(call, 0, "source"), "template compilation", "Use a fixed trusted template and pass request values as data."
    if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
        return "S35", argument(call, 0, "source"), "dynamic code execution", "Replace dynamic execution with explicit parsing and allowlisted operations."
    if name == "os.system":
        return "S28", argument(call, 0, "command"), "shell command", "Use fixed executable names and argument arrays with shell execution disabled."
    return None

def expression_calls(node):
    stack = [node] if node is not None else []
    while stack:
        current = stack.pop()
        if isinstance(current, SCOPES + (ast.NamedExpr,)):
            continue
        if isinstance(current, ast.Call):
            yield current
        stack.extend(ast.iter_child_nodes(current))

def review_expression(path, value, tracked, requests, aliases, direct_request, evaluated, add):
    for call in expression_calls(value):
        target = sink(call, aliases)
        if target is None:
            continue
        rid, argument_node, operation, fix = target
        if argument_node is None:
            continue
        evaluated.add(rid)
        line = origin(argument_node, tracked, requests, direct_request)
        if line is not None:
            add(rid, path, call.lineno, "high", f"Request-derived value from line {line} reaches {operation} through a supported local expression; intervening policy is not fully verified.", fix, "medium", evidence_kind="local_data_flow")

def statement_value(statement):
    if isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
        return statement.value
    return None

def update_tracking(statement, tracked, requests, direct_request):
    if isinstance(statement, ast.Assign):
        targets = statement.targets
    elif isinstance(statement, ast.AnnAssign):
        targets = [statement.target]
    else:
        return
    value = origin(statement.value, tracked, requests, direct_request)
    for target in targets:
        if not isinstance(target, ast.Name):
            tracked.clear()
            return
        tracked.pop(target.id, None)
        if value is not None:
            tracked[target.id] = value

def review_block(path, body, requests, aliases, direct_request, evaluated, add):
    tracked = {}
    for statement in body:
        if not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
            tracked.clear()
            continue
        value = statement_value(statement)
        if any(isinstance(n, ast.NamedExpr) for n in ast.walk(statement)):
            tracked.clear()
            continue
        review_expression(path, value, tracked, requests, aliases, direct_request, evaluated, add)
        update_tracking(statement, tracked, requests, direct_request)

def scan_flow(path, tree, requests, direct_request, evaluated, add):
    if not requests:
        return
    aliases = import_aliases(tree)
    review_block(path, tree.body, requests, aliases, direct_request, evaluated, add)
    for node in ast.walk(tree):
        if isinstance(node, FUNCTIONS):
            review_block(path, node.body, requests, aliases, direct_request, evaluated, add)
