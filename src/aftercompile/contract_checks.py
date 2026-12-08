"""Bounded contract and deployment checks without project execution."""
import ast
import re
from pathlib import PurePosixPath
from .accessibility import Document, dynamic, ancestors
from .performance import dotted
from .routes import JS, collect_routes, flask_apps, request_calls, route_matches, route_methods
from .vibe import FUNCTIONS, is_route

def emit(add,evaluated,rid,path,line,message,fix):
    evaluated.add(rid)
    add(rid,path,line,"medium",message,fix,"low")

def literal(node):
    return node.value if isinstance(node,ast.Constant) and isinstance(node.value,str) else None

def call_name(node):
    return dotted(node.func) if isinstance(node,ast.Call) else ""

def review_library(path,tree,evaluated,add):
    aliases={i.asname or i.name for n in tree.body if isinstance(n,ast.Import) for i in n.names if i.name=="json"}
    if not aliases:
        return
    for node in ast.walk(tree):
        if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) and node.func.value.id in aliases and node.func.attr in {"parse","stringify"}:
            emit(add,evaluated,"V03",path,node.lineno,"Call resembles a JavaScript JSON method on a Python standard-library json import; local rebinding is not resolved.","Verify the receiver and use json.loads or json.dumps as appropriate.")

def review_payment(path,node,evaluated,add):
    if not is_route(node) or "webhook" not in node.name.lower():
        return
    calls=[n for n in ast.walk(node) if isinstance(n,ast.Call)]
    if any(call_name(n) in {"stripe.Webhook.construct_event","Webhook.construct_event"} for n in calls):
        return
    for call in calls:
        if call_name(call)=="stripe.Event.construct_from":
            emit(add,evaluated,"F21",path,call.lineno,"Stripe event object is constructed in a webhook-looking handler without a recognized local signature verification call.","Verify the raw request body and provider signature before trusting payment events; test rejected forged and replayed events.")

def scan_contract_python(path,tree,evaluated,add):
    review_library(path,tree,evaluated,add)
    for node in ast.walk(tree):
        if isinstance(node,FUNCTIONS):
            review_payment(path,node,evaluated,add)

def scan_route_spelling(source,skipped,evaluated,add):
    if skipped:
        return
    routes,complete=collect_routes(source)
    if not complete or not routes:
        return
    literals={r.path for r in routes if "<" not in r.path and ">" not in r.path}
    for path,text in source.items():
        if PurePosixPath(path).suffix.lower() not in JS:
            continue
        for url,method,line in request_calls(text):
            if any(route_matches(r.path,url) is not False for r in routes):
                continue
            if any(p.lower().rstrip("/")==url.lower().rstrip("/") for p in literals):
                emit(add,evaluated,"F04",path,line,"Client path differs only in case or trailing slash from a literal backend route.","Check route case and slash policy, redirect behavior and proxy configuration.")

def form_keys(node):
    result=set()
    for stmt in node.body:
        value=stmt.value if isinstance(stmt,(ast.Assign,ast.Return)) else None
        if isinstance(value,ast.Subscript) and dotted(value.value)=="request.form":
            key=literal(value.slice)
            if key:
                result.add(key)
    return result

def endpoint_inventory(source):
    endpoints={"static"}
    handlers={}
    trees={}
    for path,text in source.items():
        if not path.endswith(".py"):
            continue
        try:
            tree=ast.parse(text)
        except (SyntaxError,ValueError,RecursionError):
            return None,None,None
        trees[path]=tree
        apps=flask_apps(tree)
        for node in ast.walk(tree):
            if not isinstance(node,FUNCTIONS):
                continue
            for d in node.decorator_list:
                if not isinstance(d,ast.Call) or not isinstance(d.func,ast.Attribute) or not isinstance(d.func.value,ast.Name) or d.func.value.id not in apps:
                    continue
                if d.func.attr not in {"route","get","post","put","patch","delete","head","options"}:
                    continue
                endpoint=next((k.value for k in d.keywords if k.arg=="endpoint"),None)
                if endpoint is not None and literal(endpoint) is None:
                    return None,None,None
                endpoints.add(literal(endpoint) if endpoint is not None else node.name)
                url=literal(d.args[0]) if d.args else None
                methods=route_methods(d)
                if url and methods and "POST" in methods:
                    handlers.setdefault(url,[]).append(form_keys(node))
    return endpoints,handlers,trees

def review_endpoint_calls(trees,endpoints,evaluated,add):
    for path,tree in trees.items():
        if not any(isinstance(n,ast.ImportFrom) and n.module=="flask" and any(i.name=="url_for" and i.asname is None for i in n.names) for n in tree.body):
            continue
        for node in ast.walk(tree):
            if call_name(node)!="url_for" or not node.args:
                continue
            endpoint=literal(node.args[0])
            if endpoint and "." not in endpoint and endpoint not in endpoints:
                emit(add,evaluated,"V02",path,node.lineno,"Literal url_for endpoint is absent from the recognized direct Flask endpoint inventory.","Verify registered endpoint names, extensions and dynamic route registration.")

def review_form_contract(path,doc,handlers,evaluated,add):
    if any(n.tag=="script" for n in doc.elements):
        return
    for item in doc.elements:
        if item.tag!="form" or dynamic(item) or (item.attrs.get("method") or "").lower()!="post":
            continue
        action=item.attrs.get("action") or ""
        if len(handlers.get(action,[]))!=1 or not handlers[action][0]:
            continue
        controls=[n for n in doc.elements if n.tag in {"input","select","textarea","button"} and item in ancestors(n)]
        if any(dynamic(n) for n in controls):
            continue
        names={n.attrs.get("name") for n in controls if "disabled" not in n.attrs}
        if handlers[action][0]-names:
            emit(add,evaluated,"F07",path,item.line,"Static POST form lacks at least one field directly indexed by its recognized handler.","Align the form field names and backend request contract; test missing fields and validation.")

def scan_contracts(source,skipped,evaluated,add):
    if skipped:
        return
    routes,complete=collect_routes(source)
    if not routes or not complete:
        return
    endpoints,handlers,trees=endpoint_inventory(source)
    if endpoints is None:
        return
    review_endpoint_calls(trees,endpoints,evaluated,add)
    for path,text in source.items():
        if PurePosixPath(path).suffix.lower() not in {".html",".htm"}:
            continue
        doc=Document()
        doc.feed(text)
        doc.close()
        review_form_contract(path,doc,handlers,evaluated,add)

def scan_deploy_contracts(snapshot,evaluated,add):
    for path,text in snapshot.files.items():
        p=PurePosixPath(path)
        if {"tests","examples"} & set(p.parts) or p.suffix not in {".yaml",".yml"}:
            continue
        # A literal Kubernetes Deployment document; other documents are not resolved.
        for match in re.finditer(r"(?m)^\s*revisionHistoryLimit:\s*0\s*(?:#.*)?$",text):
            if re.search(r"(?m)^kind:\s*Deployment\s*(?:#.*)?$",text) and not re.search(r"(?m)^---\s*$",text):
                emit(add,evaluated,"D18",path,text.count("\n",0,match.start())+1,"Kubernetes Deployment explicitly retains zero old ReplicaSets.","Verify an alternative rollback strategy and test recovery; retain history when appropriate.")

def scan_small_layout(path,text,evaluated,add):
    if PurePosixPath(path).suffix.lower()!=".css":
        return
    # Limited flat CSS rules inside a literal max-width media block.
    for match in re.finditer(r"@media\s*\(\s*max-width\s*:\s*(\d{2,4})px\s*\)\s*\{\s*[^{}]+\{([^{}]*)\}\s*\}",text,re.I):
        viewport=int(match[1])
        declarations=match[2]
        width=re.search(r"(?:^|;)\s*min-width\s*:\s*(\d{2,5})px\s*(?:;|$)",declarations,re.I)
        if width and int(width[1])>viewport and not re.search(r"overflow(?:-x)?\s*:",declarations,re.I):
            emit(add,evaluated,"U11",path,text.count("\n",0,match.start())+1,"Small-screen media rule sets a minimum width larger than its viewport threshold.","Inspect rendered layout and test horizontal overflow at representative viewport sizes.")
