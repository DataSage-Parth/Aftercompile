"""Additional bounded review signals. Absence of a signal is not verification."""
import ast
import re
from pathlib import PurePosixPath
from .accessibility import Document, dynamic, named
from .performance import is_query

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
LOOPS = (ast.For, ast.AsyncFor, ast.While)

def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return prefix + "." + node.attr if prefix else ""
    return ""

def report(add, rid, path, node, message, fix, severity="medium"):
    add(rid, path, node.lineno, severity, message, fix, "low")

def literal_value(node):
    return node.value if isinstance(node, ast.Constant) else None

def call_name(node):
    return dotted(node.func) if isinstance(node, ast.Call) else ""

def config_name(node):
    if isinstance(node, ast.Subscript):
        if dotted(node.value).endswith(".config"):
            return literal_value(node.slice)
    return dotted(node)

def check_config(path, tree, evaluated, add):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Constant):
            continue
        for target in node.targets:
            name = config_name(target)
            value = node.value.value
            if name == "SECURE_SSL_REDIRECT":
                evaluated.add("S40")
                if value is False:
                    report(add, "S40", path, node, "HTTPS redirect explicitly disabled; upstream TLS enforcement needs review.", "Confirm HTTPS enforcement at the application or trusted proxy.")
            if name == "PERMANENT_SESSION_LIFETIME":
                evaluated.add("S08")
                if type(value) is int and value > 30*86400:
                    report(add, "S08", path, node, "Permanent session lifetime exceeds 30 days.", "Review session expiry against the application threat model and invalidate sessions on logout.")

def route_decorators(node):
    return [d for d in node.decorator_list if isinstance(d, ast.Call)
            and isinstance(d.func, ast.Attribute) and d.func.attr in {"route","get","post","put","delete","patch"}]

def review_logout(path, node, evaluated, add):
    if node.name.lower() not in {"logout","signout","sign_out"} or not route_decorators(node):
        return
    evaluated.add("S11")
    body = [n for n in node.body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str))]
    if len(body) == 1 and isinstance(body[0], ast.Return):
        value = body[0].value
        if isinstance(value, (ast.Constant, ast.Dict)) or call_name(value) in {"jsonify","redirect"}:
            report(add,"S11",path,node,"Logout handler only returns a response; no session invalidation is visible.","Confirm server-side session/token invalidation or documented delegated logout.")

def review_reset(path, node, evaluated, add):
    if "reset" not in node.name.lower() or not any(s in node.name.lower() for s in ("token","password","otp")):
        return
    evaluated.add("S10")
    for item in ast.walk(node):
        if call_name(item) in {"random.random","random.randint","random.randrange","random.choice","random.choices","random.getrandbits"}:
            report(add,"S10",path,item,"Password-reset-related function uses a non-cryptographic random API.","Use cryptographic randomness for reset credentials and verify expiry and single use.","high")

def review_exception(path, node, evaluated, add):
    if not node.name:
        return
    for item in node.body:
        if not isinstance(item, ast.Return):
            continue
        evaluated.add("S46")
        for value in ast.walk(item):
            if call_name(value) in {"str","repr"} and value.args and dotted(value.args[0]) == node.name:
                report(add,"S46",path,item,"Exception text is returned directly; an API response may expose internal details.","Return a generic public error and log details privately.")
                break

def review_csp(path, node, evaluated, add):
    if call_name(node).split(".")[-1] != "Talisman":
        return
    for kw in node.keywords:
        if kw.arg == "content_security_policy":
            evaluated.add("S47")
            if isinstance(kw.value, ast.Constant) and kw.value.value is None:
                report(add,"S47",path,node,"Talisman content security policy is explicitly disabled.","Configure a suitable policy and verify deployed response headers.")

def review_debug_route(path, node, evaluated, add):
    for decorator in route_decorators(node):
        if not decorator.args:
            continue
        url = literal_value(decorator.args[0])
        if isinstance(url, str):
            evaluated.add("D19")
            if url.rstrip("/") in {"/debug","/api/debug","/__debug__"}:
                report(add,"D19",path,node,"Debug-looking route appears in source; deployment exposure is not established.","Disable development endpoints in production or enforce appropriate authorization.")

def review_imports(path, tree, evaluated, add):
    if PurePosixPath(path).name == "__init__.py":
        return
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    strings = " ".join(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str))
    if used & {"globals","locals","eval","exec","__getattr__"}:
        return
    for node in tree.body:
        if not isinstance(node, (ast.Import, ast.ImportFrom)) or getattr(node,"module",None) == "__future__":
            continue
        for alias in node.names:
            if alias.name == "*" or alias.name.startswith("."):
                continue
            bound = alias.asname or alias.name.split(".")[0]
            evaluated.add("C02")
            if bound not in used and bound not in strings and not bound.startswith("_"):
                report(add,"C02",path,node,"Module-level import has no visible name reference; intentional side effects or re-exports may exist.","Remove only after confirming the import is not required for registration or public API.","low")

def review_locals(path, node, evaluated, add):
    used = {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    if used & {"locals","globals","eval","exec"}:
        return
    for item in node.body:
        if not isinstance(item, ast.Assign) or not isinstance(item.value, ast.Constant):
            continue
        for target in item.targets:
            if not isinstance(target, ast.Name) or target.id.startswith("_"):
                continue
            evaluated.add("C03")
            if target.id not in used:
                report(add,"C03",path,item,"Literal local assignment has no visible read in this function.","Remove unused state if it has no intended diagnostic or introspection purpose.","low")

def review_duplicate_names(path, tree, evaluated, add):
    seen = set()
    for node in tree.body:
        if not isinstance(node, FUNCTIONS) or node.decorator_list:
            continue
        evaluated.add("C24")
        if node.name in seen:
            report(add,"C24",path,node,"Repeated undecorated module-level function name shadows an earlier definition.","Consolidate duplicate definitions or use distinct names if both behaviors are required.")
        seen.add(node.name)

def loop_calls(node):
    stack = list(node.body)
    while stack:
        child = stack.pop()
        if isinstance(child, FUNCTIONS + (ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(child, ast.Call):
            yield child
        stack.extend(ast.iter_child_nodes(child))

def review_loop(path, node, evaluated, add):
    for call in loop_calls(node):
        name = call_name(call)
        if name == "sorted" and call.args and isinstance(call.args[0], ast.Name):
            evaluated.add("P08")
            report(add,"P08",path,call,"Sorting occurs inside a loop; repeated work may be avoidable.","Measure whether sorting can be moved out of the loop without changing behavior.","low")
        if name in {"db.session.add","db.session.delete","db.session.commit","session.commit"}:
            evaluated.add("P31")
            report(add,"P31",path,call,"Database write-related operation occurs in a loop.","Measure write counts and consider safe batching.")
        if name in {"db.session.commit","session.commit"}:
            evaluated.add("F16")
            report(add,"F16",path,call,"Commit inside a loop may leave partial updates if later iterations fail.","Define intended transaction boundaries and test failure atomicity.")

def review_queries(path, node, evaluated, add):
    previous = None
    for stmt in node.body:
        value = stmt.value if isinstance(stmt, (ast.Assign, ast.Expr, ast.AnnAssign)) else None
        if not isinstance(value, ast.Call) or not is_query(value):
            previous = None
            continue
        evaluated.add("P05")
        current = ast.dump(value, include_attributes=False)
        if current == previous:
            report(add,"P05",path,value,"Consecutive identical ORM query expressions may repeat database work.","Check consistency requirements before reusing a query result.","low")
        previous = current

def review_connections(path, node, evaluated, add):
    for stmt in node.body:
        if not isinstance(stmt, ast.Assign) or call_name(stmt.value) != "sqlite3.connect":
            continue
        if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
            continue
        name = stmt.targets[0].id
        evaluated.add("P09")
        # Only flag simple functions with no visible close or ownership transfer.
        if any(isinstance(n, ast.Return) and n.value is not None for n in ast.walk(node)):
            continue
        if any(call_name(n) == name+".close" for n in ast.walk(node)):
            continue
        report(add,"P09",path,stmt,"SQLite connection is allocated without a visible close or returned value.","Use explicit connection cleanup, including exception paths, and confirm ownership.")

def review_function(path,node,evaluated,add):
    review_logout(path,node,evaluated,add)
    review_reset(path,node,evaluated,add)
    review_debug_route(path,node,evaluated,add)
    review_locals(path,node,evaluated,add)
    review_queries(path,node,evaluated,add)
    review_connections(path,node,evaluated,add)

def scan_expanded_python(path,tree,evaluated,add):
    check_config(path,tree,evaluated,add)
    review_imports(path,tree,evaluated,add)
    review_duplicate_names(path,tree,evaluated,add)
    for node in ast.walk(tree):
        if isinstance(node, FUNCTIONS):
            review_function(path,node,evaluated,add)
        elif isinstance(node, LOOPS):
            review_loop(path,node,evaluated,add)
        elif isinstance(node, ast.ExceptHandler):
            review_exception(path,node,evaluated,add)
        elif isinstance(node, ast.Call):
            review_csp(path,node,evaluated,add)

def scan_expanded_html(path,text,evaluated,add):
    doc = Document()
    doc.feed(text)
    doc.close()
    ids = {item.attrs["id"] for item in doc.elements if item.attrs.get("id")}
    images = 0
    for item in doc.elements:
        attrs = item.attrs
        if dynamic(item):
            continue
        if item.tag == "img":
            images += 1
            if images > 3:
                evaluated.add("P18")
                if attrs.get("loading") != "lazy":
                    add("P18",path,item.line,"low","Image beyond the first three has no lazy-loading hint; viewport position is unknown.","Lazy-load genuinely offscreen images, retaining eager loading for critical images.","low")
        if item.tag == "dialog" or attrs.get("role") in {"dialog","alertdialog"}:
            evaluated.add("U13")
            if not named(item,ids):
                add("U13",path,item.line,"medium","Dialog has no recognized accessible name.","Provide an accessible dialog name and test focus management.","medium")
        if item.tag == "meta" and (attrs.get("name") or "").lower() == "robots":
            evaluated.add("U15")
            if "noindex" in (attrs.get("content") or "").lower().split(","):
                add("U15",path,item.line,"low","Page explicitly requests no indexing; verify intended search visibility.","Keep noindex for private or intentionally excluded pages; remove only where indexing is desired.","low")

def scan_expanded_configs(snapshot,evaluated,add):
    for path,text in snapshot.files.items():
        p = PurePosixPath(path)
        if {"tests","examples"} & set(p.parts):
            continue
        if p.suffix.lower() == ".sql":
            evaluated.add("S48")
            for match in re.finditer(r"(?im)^\s*GRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\b[^;\n]+\bTO\s+PUBLIC\s*;",text):
                add("S48",path,text.count("\n",0,match.start())+1,"high","SQL grants all privileges to PUBLIC; effective access requires review.","Grant only required privileges to intended database roles.","medium")
        if p.name.lower() in {"compose.yaml","compose.yml","docker-compose.yml","docker-compose.yaml"}:
            evaluated.add("D20")
            for match in re.finditer(r"(?m)^\s*mem_limit:\s*0(?:[kKmMgG][bB]?)?\s*(?:#.*)?$",text):
                add("D20",path,text.count("\n",0,match.start())+1,"medium","Compose memory limit is explicitly zero; runtime limit semantics require review.","Set and validate suitable workload resource limits.","low")
