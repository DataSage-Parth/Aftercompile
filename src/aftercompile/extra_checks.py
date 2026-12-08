"""Additional narrow Python and configuration checks."""
import ast
from pathlib import PurePosixPath

def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return prefix + "." + node.attr if prefix else ""
    return ""

def review_datetime(path, tree, evaluated, add):
    aliases = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "datetime":
            aliases.update(i.asname or i.name for i in node.names if i.name == "datetime")
        elif isinstance(node, ast.Import):
            aliases.update((i.asname or i.name) + ".datetime" for i in node.names if i.name == "datetime")
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and dotted(node.func.value) in aliases:
            evaluated.add("F22")
            if node.func.attr == "utcnow":
                add("F22", path, node.lineno, "medium", "utcnow() returns a naive UTC datetime.", "Use timezone-aware UTC values where timestamps cross system boundaries; verify database serialization.")

def review_resource_config(path, tree, evaluated, add):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Constant):
            continue
        for target in node.targets:
            if not isinstance(target, ast.Subscript) or not isinstance(target.slice, ast.Constant):
                continue
            if target.slice.value != "MAX_CONTENT_LENGTH" or not dotted(target.value).endswith(".config"):
                continue
            evaluated.add("S37")
            if node.value.value is None or node.value.value == 0:
                add("S37", path, node.lineno, "medium", "Request body size limit is unset or zero; effective upstream limits require review.", "Set a suitable positive request size limit and verify proxy and upload constraints.")

def scan_extra(path, tree, evaluated, add):
    review_datetime(path, tree, evaluated, add)
    review_resource_config(path, tree, evaluated, add)

def scan_environment(snapshot, evaluated, add):
    candidates = [p for p in snapshot.names if PurePosixPath(p).name in {".env", ".env.local", ".env.production"}]
    for path in sorted(candidates):
        folder = PurePosixPath(path).parent
        evaluated.add("D02")
        if not any(str(folder / name) in snapshot.names for name in (".env.example", ".env.sample", ".env.template")):
            add("D02", path, 1, "low", "Environment configuration exists without a recognized adjacent example file.", "Document required variable names in a safe example file without real credentials.")
