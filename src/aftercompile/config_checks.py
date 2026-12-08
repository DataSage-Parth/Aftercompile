"""Dependency and configuration review signals without network access."""
import ast
import json
from pathlib import PurePosixPath
import re

BARE_PYTHON = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9_,. -]+\])?$")

def manifest_paths(snapshot):
    for path, text in snapshot.files.items():
        if any(p in {"tests", "examples"} for p in PurePosixPath(path).parts):
            continue
        yield path, text

def npm_manifest(path, text, names, evaluated, add):
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return
    if not isinstance(data, dict):
        return
    dependencies = data.get("dependencies", {})
    if not isinstance(dependencies, dict) or not dependencies:
        return
    evaluated.update({"S55", "S56"})
    root = PurePosixPath(path).parent
    # A monorepo can use a lockfile at any ancestor directory.
    parents = (root, *root.parents)
    lock_names = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"}
    locked = any(str(parent / lock) in names for parent in parents for lock in lock_names)
    if not locked:
        add("S56", path, 1, "medium", "Dependency manifest has no recognized lockfile in its directory or ancestors.", "Generate and commit an appropriate package-manager lockfile for reproducible application builds.")
    # Ranges are normal when a lockfile fixes the resolved versions.
    if not locked and any(isinstance(v, str) and v in {"*", "latest", ""} for v in dependencies.values()):
        add("S55", path, 1, "medium", "Runtime dependency uses a floating latest or wildcard version without a recognized lockfile.", "Use a deliberate version range and commit a reproducible lockfile.")
    if not locked and any(isinstance(v, str) and v.startswith(("^", "~", ">")) for v in dependencies.values()):
        add("S55", path, 1, "low", "Runtime version ranges are not accompanied by a recognized lockfile.", "For an application, lock resolved versions and verify upgrades through tests.")

def python_requirements(path, text, evaluated, add):
    for line_number, line in enumerate(text.splitlines(), 1):
        spec = line.split("#", 1)[0].strip()
        if not spec or spec.startswith("-"):
            continue
        spec = spec.split(";", 1)[0].strip()
        if BARE_PYTHON.fullmatch(spec):
            evaluated.add("S55")
            add("S55", path, line_number, "low", "Python requirement has no version constraint.", "For deployment, use a reproducible resolved dependency set; libraries may intentionally declare broad compatibility.")
        elif re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?\s*(?:==|~=|>=|<=|!=|>|<)", spec):
            evaluated.add("S55")

def scan_manifests(snapshot, evaluated, add):
    for path, text in manifest_paths(snapshot):
        base = PurePosixPath(path).name
        if base == "package.json":
            npm_manifest(path, text, snapshot.names, evaluated, add)
        elif base == "requirements.txt" or (base.startswith("requirements-") and base.endswith(".txt")):
            python_requirements(path, text, evaluated, add)

def scan_jwt_options(path, node, evaluated, add):
    for keyword in node.keywords:
        if keyword.arg != "options" or not isinstance(keyword.value, ast.Dict):
            continue
        for key, value in zip(keyword.value.keys, keyword.value.values):
            if not isinstance(key, ast.Constant) or not isinstance(value, ast.Constant):
                continue
            if key.value in {"verify_signature", "verify_exp"}:
                rid = "S06" if key.value == "verify_signature" else "S07"
                evaluated.add(rid)
                if value.value is False:
                    add(rid, path, node.lineno, "high", "JWT verification control explicitly disabled.", "Enforce signature and expiration verification as applicable; test rejected invalid or expired tokens.")

def scan_cookie_flags(path, node, evaluated, add):
    for keyword in node.keywords:
        if keyword.arg not in {"secure", "httponly"} or not isinstance(keyword.value, ast.Constant):
            continue
        evaluated.add("S43")
        if keyword.value.value is False:
            add("S43", path, node.lineno, "medium", "Cookie protection explicitly disabled; cookie sensitivity requires review.", "Use Secure on HTTPS and HttpOnly for sensitive session cookies unless a documented design requires otherwise.")

def scan_timeout(path, node, receiver, evaluated, add):
    evaluated.add("P13")
    timeout = next((k.value for k in node.keywords if k.arg == "timeout"), None)
    if isinstance(timeout, ast.Constant) and timeout.value is None:
        add("P13", path, node.lineno, "medium", "Outbound HTTP call explicitly disables its timeout.", "Set bounded connection and read timeouts and handle timeout failures.")
    elif timeout is None and receiver == "requests" and all(k.arg is not None for k in node.keywords):
        add("P13", path, node.lineno, "medium", "Requests call has no visible timeout argument.", "Set a bounded timeout or verify that a trusted wrapper enforces one.")

def scan_config_call(path, node, evaluated, add):
    if not isinstance(node.func, ast.Attribute):
        return
    receiver = node.func.value
    method = node.func.attr
    if isinstance(receiver, ast.Name) and receiver.id == "jwt" and method == "decode":
        scan_jwt_options(path, node, evaluated, add)
    if method == "set_cookie":
        scan_cookie_flags(path, node, evaluated, add)
    if isinstance(receiver, ast.Name) and receiver.id in {"requests", "httpx"} and method in {"get", "post", "put", "patch", "delete", "request", "head"}:
        scan_timeout(path, node, receiver.id, evaluated, add)
