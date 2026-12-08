"""Narrow signals for placeholder behavior and misleading success paths."""
import ast

MUTATION = {"post", "put", "patch", "delete"}
MOCK_NAMES = {"mock_data", "dummy_data", "fake_data", "sample_data"}
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)

def name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""

def is_route(node):
    return any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in MUTATION | {"get", "route"} for d in node.decorator_list)

def mutation_route(node):
    for decorator in node.decorator_list:
        if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
            continue
        if decorator.func.attr in MUTATION:
            return True
        if decorator.func.attr != "route":
            continue
        for kw in decorator.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                if any(isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value.lower() in MUTATION for v in kw.value.elts):
                    return True
    return False

def response_value(node):
    if isinstance(node, ast.Tuple) and len(node.elts) == 2:
        status = node.elts[1]
        if not isinstance(status, ast.Constant) or type(status.value) is not int or not 200 <= status.value < 300:
            return None
        node = node.elts[0]
    if isinstance(node, ast.Call) and name(node.func) == "jsonify":
        if node.args and len(node.args) == 1 and not node.keywords:
            return node.args[0]
        if not node.args and all(k.arg is not None for k in node.keywords):
            return ast.Dict(keys=[ast.Constant(k.arg) for k in node.keywords], values=[k.value for k in node.keywords])
    return node

def success_response(node):
    value = response_value(node)
    if not isinstance(value, ast.Dict):
        return False
    for key, item in zip(value.keys, value.values):
        if not isinstance(key, ast.Constant) or not isinstance(item, ast.Constant):
            continue
        if key.value in {"success", "ok"} and item.value is True:
            return True
        if key.value == "status" and item.value in {"success", "ok"}:
            return True
    return False

def empty_fallback(node):
    return (isinstance(node, (ast.List, ast.Tuple, ast.Set)) and not node.elts
            or isinstance(node, ast.Dict) and not node.keys
            or isinstance(node, ast.Constant) and node.value is None)

def scoped_nodes(root):
    stack = list(ast.iter_child_nodes(root))
    while stack:
        node = stack.pop()
        if isinstance(node, FUNCTIONS + (ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))

def broad_handler(node):
    return node.type is None or isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}

def review_handler(path, node, evaluated, add):
    if not broad_handler(node):
        return
    evaluated.update({"F18", "V18"})
    # Restrict to a single return: logging, explicit recovery, and other
    # handling must be reviewed separately.
    if len(node.body) != 1 or not isinstance(node.body[0], ast.Return):
        return
    statement = node.body[0]
    if success_response(statement.value):
        add("F18", path, statement.lineno, "high", "Broad exception handler returns an explicit success response without visible recovery.", "Return an appropriate failure response or demonstrate and test successful recovery.")
    elif empty_fallback(statement.value):
        add("V18", path, statement.lineno, "medium", "Broad exception handler silently returns an empty or null fallback.", "Distinguish expected absence from operational failures; log or propagate unexpected exceptions.", "medium")

def review_mutation(path, node, evaluated, add):
    if not mutation_route(node):
        return
    evaluated.add("V10")
    body = node.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        body = body[1:]
    if len(body) == 1 and isinstance(body[0], ast.Return) and success_response(body[0].value):
        add("V10", path, body[0].lineno, "medium", "Mutation route consists only of a fixed success response; no state change is visible in its body.", "Verify whether a mutation is required and implement it with an integration test.", "medium")

def review_mock_data(path, node, evaluated, add):
    if not is_route(node):
        return
    evaluated.add("F17")
    for statement in scoped_nodes(node):
        if isinstance(statement, ast.Return):
            value = response_value(statement.value)
            if isinstance(value, ast.Name) and value.id.lower() in MOCK_NAMES:
                add("F17", path, statement.lineno, "medium", "Route returns a variable explicitly named as mock or sample data.", "Verify whether this is an intentional demo endpoint or replace it with the required data source.", "low")

def scan_vibe(path, tree, evaluated, add):
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            review_handler(path, node, evaluated, add)
        elif isinstance(node, FUNCTIONS):
            review_mutation(path, node, evaluated, add)
            review_mock_data(path, node, evaluated, add)
