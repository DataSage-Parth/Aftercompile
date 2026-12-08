"""Bounded Python maintainability signals without executing source."""
import ast
from pathlib import PurePosixPath

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
TERMINATORS = (ast.Return, ast.Raise, ast.Break, ast.Continue)

def review_dead_code(path, tree, evaluated, add):
    evaluated.add("C04")
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            body = getattr(node, field, None)
            if not isinstance(body, list):
                continue
            for previous, current in zip(body, body[1:]):
                if isinstance(previous, TERMINATORS):
                    add("C04", path, current.lineno, "medium", "Statement follows an unconditional control-flow terminator in the same block.", "Remove unreachable code or correct the intended control flow.", "high")
                    break

def review_globals(path, tree, evaluated, add):
    evaluated.add("C12")
    for node in ast.walk(tree):
        if isinstance(node, ast.Global) and len(node.names) >= 3:
            add("C12", path, node.lineno, "low", "One global declaration exposes at least three mutable module-level bindings.", "Prefer explicit state and dependency passing; verify whether shared global state is necessary.")

def review_duplicate_functions(path, tree, evaluated, add):
    seen = set()
    for node in ast.walk(tree):
        if not isinstance(node, FUNCTIONS):
            continue
        body = [n for n in node.body if not isinstance(n, ast.Expr) or not isinstance(n.value, ast.Constant) or not isinstance(n.value.value, str)]
        if len(body) < 4:
            continue
        evaluated.add("C01")
        key = ast.dump(ast.Module(body=body, type_ignores=[]), include_attributes=False)
        if key in seen:
            add("C01", path, node.lineno, "low", "Function body duplicates another substantial body in this file.", "Review whether a shared helper would remove duplication without coupling independent behavior.")
        seen.add(key)

def review_deprecated(path, tree, evaluated, add):
    evaluated.add("C19")
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "collections":
            if any(alias.name in {"Mapping", "MutableMapping", "Sequence", "Iterable", "Callable"} for alias in node.names):
                add("C19", path, node.lineno, "medium", "Legacy collections abstract base class import is incompatible with modern Python versions.", "Import the abstract base class from collections.abc and test supported Python versions.", "high")

def review_constant_asserts(path, tree, evaluated, add):
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and isinstance(node.test, ast.Constant):
            evaluated.add("V15")
            if node.test.value is True:
                add("V15", path, node.lineno, "medium", "Assertion is a constant true value and cannot validate behavior.", "Assert an observable result of the function under test.", "high")

def scan_quality(path, tree, evaluated, add):
    review_dead_code(path, tree, evaluated, add)
    review_globals(path, tree, evaluated, add)
    review_duplicate_functions(path, tree, evaluated, add)
    review_deprecated(path, tree, evaluated, add)

def scan_test_quality(snapshot, evaluated, add):
    for path, source in snapshot.files.items():
        p = PurePosixPath(path)
        if p.suffix != ".py" or not ("tests" in p.parts or p.name.startswith("test_")):
            continue
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            continue
        review_constant_asserts(path, tree, evaluated, add)
