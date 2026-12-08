"""Focused static review signals for deployment, HTML and Python imports."""
import ast
import re
from pathlib import PurePosixPath
from .accessibility import Document, dynamic
from .routes import collect_routes

def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return base + "." + node.attr if base else ""
    return ""

def emit(add, rid, path, line, message, fix, severity="medium"):
    add(rid, path, line, severity, message, fix, "low")

def config_key(target):
    if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
        if dotted(target.value).endswith(".config"):
            return target.slice.value
    if isinstance(target, ast.Name):
        return target.id
    return None

def review_config(path, tree, evaluated, add):
    controls = {
        "RATELIMIT_ENABLED": ("S09", "Rate limiting is explicitly disabled.", "Enable appropriate login throttling and test the deployed rate-limit policy."),
        "SECURE_CONTENT_TYPE_NOSNIFF": ("S42", "Content-type sniffing protection is explicitly disabled.", "Check effective security headers at the app or trusted proxy."),
    }
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Constant):
            continue
        for target in node.targets:
            key = config_key(target)
            if not isinstance(key, str) or key not in controls:
                continue
            rid, msg, fix = controls[key]
            evaluated.add(rid)
            if node.value.value is False:
                emit(add, rid, path, node.lineno, msg, fix)

def review_calls(path, tree, evaluated, add):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        if name == "logging.disable" and node.args:
            evaluated.add("D11")
            if dotted(node.args[0]) == "logging.CRITICAL":
                emit(add, "D11", path, node.lineno, "Standard Python logging is disabled through CRITICAL.", "Preserve appropriate operational logging and verify redaction.")
        if name in {"client.chat.completions.create", "client.responses.create"}:
            evaluated.add("P30")
            for kw in node.keywords:
                if kw.arg in {"max_tokens", "max_completion_tokens", "max_output_tokens"} and isinstance(kw.value, ast.Constant) and kw.value.value is None:
                    emit(add, "P30", path, node.lineno, "AI output token limit is explicitly null; provider and application limits need review.", "Set workload-appropriate output and usage limits.")

def review_ai_loops(path, tree, evaluated, add):
    for node in ast.walk(tree):
        if not isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            continue
        stack = list(node.body)
        while stack:
            child = stack.pop()
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(child, ast.Call) and dotted(child.func) in {"client.chat.completions.create", "client.responses.create"}:
                evaluated.add("P29")
                emit(add, "P29", path, child.lineno, "Recognized AI client call appears inside a loop; usage can scale with input.", "Measure token use and consider batching, caching or explicit request budgets.")
            stack.extend(ast.iter_child_nodes(child))

def scan_final_python(path, tree, evaluated, add):
    review_config(path, tree, evaluated, add)
    review_calls(path, tree, evaluated, add)
    review_ai_loops(path, tree, evaluated, add)

def review_button(path, item, no_scripts, evaluated, add):
    if item.tag != "button" or not no_scripts or dynamic(item):
        return
    attrs = item.attrs
    if attrs.get("type") != "button" or "disabled" in attrs:
        return
    if any(k.startswith(("on", "data-", "popovertarget", "command")) for k in attrs):
        return
    evaluated.add("F02")
    emit(add, "F02", path, item.line, "Standalone button has no visible action in this script-free static page.", "Confirm the intended interaction and connect it to a tested action.")

def review_form(path, item, evaluated, add):
    if item.tag != "form" or dynamic(item):
        return
    evaluated.add("F08")
    if "novalidate" in item.attrs:
        emit(add, "F08", path, item.line, "Native browser form validation is disabled; replacement validation is not established.", "Verify server-side validation and any intentional custom client validation.")

def review_overflow(path, item, evaluated, add):
    style = item.attrs.get("style") or ""
    if not style or dynamic(item):
        return
    width = re.search(r"(?:^|;)\s*(?:min-)?width\s*:\s*(\d{1,5})px\s*(?:;|$)", style, re.I)
    if width:
        evaluated.add("U02")
        if int(width.group(1)) >= 1200 and not re.search(r"max-width\s*:", style, re.I):
            emit(add, "U02", path, item.line, "Large fixed inline width may cause horizontal overflow on smaller screens.", "Check the responsive layout in a browser and use a flexible width if appropriate.", "low")

def scan_final_html(path, text, evaluated, add):
    doc = Document()
    doc.feed(text)
    doc.close()
    no_scripts = not any(n.tag == "script" for n in doc.elements)
    for item in doc.elements:
        review_button(path, item, no_scripts, evaluated, add)
        review_form(path, item, evaluated, add)
        review_overflow(path, item, evaluated, add)

def review_environment(path, text, evaluated, add):
    evaluated.add("D07")
    for match in re.finditer(r"(?im)^\s*FLASK_ENV\s*=\s*['\"]?development['\"]?\s*(?:#.*)?$", text):
        emit(add, "D07", path, text.count("\n",0,match.start())+1, "Production-named environment file selects Flask development mode.", "Verify production environment configuration; the effective Flask version and settings require review.")

def review_server(path, text, evaluated, add):
    evaluated.add("D16")
    for match in re.finditer(r"(?im)^\s*web:\s*(?:gunicorn|uvicorn)\b[^\n]*\s--reload(?:\s|$)", text):
        emit(add, "D16", path, text.count("\n",0,match.start())+1, "Web process command enables development reload.", "Disable reload in production and verify the chosen process manager.")

def scan_final_configs(snapshot, evaluated, add):
    for path, text in snapshot.files.items():
        p = PurePosixPath(path)
        if {"tests","examples"} & set(p.parts):
            continue
        if p.name == ".env.production":
            review_environment(path, text, evaluated, add)
        if p.name == "Procfile":
            review_server(path, text, evaluated, add)

def scan_health(source, skipped, evaluated, add):
    routes, complete = collect_routes(source)
    if not routes or not complete or skipped:
        return
    evaluated.add("D10")
    health_paths = {"/health", "/healthz", "/ready", "/readyz", "/livez", "/api/health", "/api/healthz"}
    if not any(r.path.rstrip("/") in health_paths and "GET" in r.methods for r in routes):
        emit(add, "D10", routes[0].file, routes[0].line, "No conventional GET health endpoint is present in the recognized Flask route inventory.", "Confirm platform health-check requirements and add a suitable endpoint if needed.", "low")

def relative_imports(path, tree, names, evaluated, add):
    p = PurePosixPath(path)
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom) or not node.level or not node.module:
            continue
        parent = p.parent
        if str(parent / "__init__.py") not in names:
            continue
        for _ in range(node.level-1):
            parent = parent.parent
        target = parent.joinpath(*node.module.split("."))
        evaluated.add("C18")
        if str(target.with_suffix(".py")) not in names and str(target / "__init__.py") not in names:
            emit(add, "C18", path, node.lineno, "Explicit relative import has no matching local module in the supplied package inventory.", "Verify the package layout, generated modules and import path before editing.")

def scan_local_imports(source, names, skipped, evaluated, add):
    if skipped:
        return
    for path, text in source.items():
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            continue
        relative_imports(path, tree, names, evaluated, add)
