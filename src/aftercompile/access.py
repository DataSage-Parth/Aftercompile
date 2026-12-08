"""Conservative Flask access-control and request-binding review signals."""
import ast
import re

AUTH = {"login_required", "jwt_required", "auth_required", "require_auth", "authenticated", "admin_required", "role_required", "roles_required", "permission_required", "requires_auth"}
ROLE = {"admin_required", "role_required", "roles_required", "permission_required", "require_role", "require_admin"}
ROUTE = {"route", "get", "post", "put", "patch", "delete"}
SENSITIVE = {"admin", "account", "profile", "dashboard", "settings", "private"}
ROLE_FIELDS = {"role", "is_admin", "permissions", "is_staff"}

def name(node):
    if isinstance(node, ast.Call):
        return name(node.func)
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""

def route_paths(function):
    for decorator in function.decorator_list:
        if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
            continue
        if decorator.func.attr not in ROUTE:
            continue
        if decorator.args and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str):
            yield decorator.args[0].value

def has_local_guard(function):
    for node in ast.walk(function):
        if isinstance(node, ast.If):
            words = {name(item) for item in ast.walk(node.test)}
            if words & {"is_authenticated", "is_admin", "current_user", "role", "permissions", "identity"}:
                return True
        if isinstance(node, ast.Call) and name(node) in AUTH | ROLE:
            return True
    return False

def has_global_hook(tree):
    return any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(name(d) in {"before_request", "before_app_request"} for d in node.decorator_list)
        for node in ast.walk(tree)
    )

def review_route(path, function, evaluated, add, global_hook):
    segments = {part for route in route_paths(function) for part in re.split(r"[/_-]+", route.lower())}
    if not segments & SENSITIVE:
        return
    decorators = {name(d) for d in function.decorator_list}
    evaluated.add("S03")
    if "admin" in segments:
        evaluated.update({"S04", "S05"})
    if global_hook or has_local_guard(function):
        return
    # Unknown decorators may implement authorization: do not assume they do not.
    if decorators - ROUTE - AUTH - ROLE:
        return
    if not decorators & (AUTH | ROLE):
        add("S03", path, function.lineno, "high", "Sensitive-looking Flask route has no recognized local authentication guard; app-wide middleware is not resolved.", "Trace application and blueprint guards; enforce authentication where required and test anonymous requests.", "low")
    if "admin" in segments and not decorators & ROLE:
        rule = "S04" if decorators & AUTH else "S05"
        add(rule, path, function.lineno, "high", "Admin-looking Flask route has no recognized role guard; effective access policy needs review.", "Verify administrator authorization on the server and test anonymous, ordinary and administrator accounts.", "low")

def review_bindings(path, tree, requests, direct_request, evaluated, add):
    if not requests:
        return
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and target.attr in ROLE_FIELDS:
                    evaluated.add("S12")
                    if direct_request(node.value, requests):
                        add("S12", path, node.lineno, "high", "Request value assigned directly to a privilege-related attribute.", "Derive roles and privileges from trusted server policy, not client input.")
        elif isinstance(node, ast.Call):
            if name(node.func) not in {"User", "Account", "update", "update_from_dict"}:
                continue
            for keyword in node.keywords:
                if keyword.arg is None:
                    evaluated.add("S36")
                    if direct_request(keyword.value, requests):
                        add("S36", path, node.lineno, "high", "Request data expanded directly into a model or update call; field allowlisting is not visible.", "Explicitly allowlist writable fields; enforce ownership and exclude privilege attributes.")
                elif keyword.arg in ROLE_FIELDS:
                    evaluated.add("S12")
                    if direct_request(keyword.value, requests):
                        add("S12", path, node.lineno, "high", "Client input passed directly to a privilege-related field.", "Assign privileges from trusted server-side policy.")

def scan_access(path, tree, requests, direct_request, evaluated, add):
    imports_flask = any(
        isinstance(n, ast.ImportFrom) and n.module == "flask"
        or isinstance(n, ast.Import) and any(i.name == "flask" for i in n.names)
        for n in ast.walk(tree)
    )
    if imports_flask:
        global_hook = has_global_hook(tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                review_route(path, node, evaluated, add, global_hook)
    review_bindings(path, tree, requests, direct_request, evaluated, add)
