"""Focused consistency and authorization review signals."""
import ast
from .access import ROUTE, name, route_paths, has_local_guard, has_global_hook
from .routes import collect_routes
from .accessibility import Document, dynamic
from .performance import dotted
from .vibe import FUNCTIONS, is_route

def emit(add,evaluated,rid,path,line,message,fix):
    evaluated.add(rid)
    add(rid,path,line,"medium",message,fix,"low")

def review_internal(path,node,global_hook,evaluated,add):
    if not any(p.startswith(("/internal/","/api/internal/")) for p in route_paths(node)):
        return
    decorators={name(d) for d in node.decorator_list}
    if global_hook or has_local_guard(node) or decorators - ROUTE:
        return
    emit(add,evaluated,"S44",path,node.lineno,"Internal-looking route lacks a visible local access guard; upstream controls are unresolved.","Verify deployment exposure and server-side authorization with anonymous and unauthorized requests.")

def review_auth(path,node,evaluated,add):
    if not is_route(node):
        return
    decorators={name(d) for d in node.decorator_list}
    if {"login_required","jwt_required"} <= decorators:
        emit(add,evaluated,"V08",path,node.lineno,"Route combines session-login and JWT authentication decorators.","Verify that both authentication mechanisms are intentionally required and test identity consistency.")

def review_contradiction(path,node,evaluated,add):
    if not isinstance(node,ast.BoolOp) or not isinstance(node.op,ast.And):
        return
    values={}
    for expr in node.values:
        if not isinstance(expr,ast.Compare) or len(expr.ops)!=1 or not isinstance(expr.ops[0],ast.Eq):
            continue
        if not isinstance(expr.left,ast.Name) or not isinstance(expr.comparators[0],ast.Constant):
            continue
        value=expr.comparators[0].value
        if not isinstance(value,str):
            continue
        key=expr.left.id
        if key in values and values[key]!=value:
            emit(add,evaluated,"V07",path,node.lineno,"Conjunction requires one variable to equal two different string literals.","Verify intended business states and replace contradictory conditions with tested logic.")
        values[key]=value

def review_version(path,node,evaluated,add):
    if not isinstance(node,ast.ImportFrom) or node.module!="collections":
        return
    if any(i.name in {"Mapping","MutableMapping","Sequence","Iterable","Callable"} for i in node.names):
        emit(add,evaluated,"V19",path,node.lineno,"Legacy collections import is incompatible with current supported Python versions.","Use collections.abc and verify compatibility against the target Python versions.")

def review_validation(path,node,flask_request,evaluated,add):
    if not flask_request or not is_route(node):
        return
    for stmt in node.body:
        value=stmt.value if isinstance(stmt,(ast.Assign,ast.Return)) else None
        if not isinstance(value,ast.Call) or dotted(value.func) not in {"int","float"} or not value.args:
            continue
        arg=value.args[0]
        if isinstance(arg,ast.Subscript) and dotted(arg.value) in {"request.args","request.form"}:
            emit(add,evaluated,"S34",path,stmt.lineno,"Direct numeric conversion of request data is not locally guarded in this statement.","Validate numeric input and handle missing or malformed values; confirm any global error handlers.")

def scan_consistency_python(path,tree,evaluated,add):
    hook=has_global_hook(tree)
    flask_request=any(isinstance(n,ast.ImportFrom) and n.module=="flask" and any(i.name=="request" and i.asname is None for i in n.names) for n in tree.body)
    for node in ast.walk(tree):
        if isinstance(node,FUNCTIONS):
            review_internal(path,node,hook,evaluated,add)
            review_auth(path,node,evaluated,add)
            review_validation(path,node,flask_request,evaluated,add)
        elif isinstance(node,ast.BoolOp):
            review_contradiction(path,node,evaluated,add)
        elif isinstance(node,ast.ImportFrom):
            review_version(path,node,evaluated,add)

def scan_duplicate_routes(source,skipped,evaluated,add):
    if skipped:
        return
    routes,complete=collect_routes(source)
    if not complete:
        return
    seen={}
    for route in routes:
        for method in route.methods:
            key=(route.path,method)
            previous=seen.get(key)
            if previous is not None and (previous.file,previous.line)!=(route.file,route.line):
                emit(add,evaluated,"V16",route.file,route.line,"Repeated literal route path and HTTP method in one recognized Flask application.","Verify whether both handlers are intended; consolidate conflicting registrations and test routing.")
            seen[key]=route

def scan_contrast(path,text,evaluated,add):
    doc=Document()
    doc.feed(text)
    doc.close()
    for item in doc.elements:
        if dynamic(item):
            continue
        style=item.attrs.get("style") or ""
        pairs=[part.split(":",1) for part in style.split(";") if ":" in part]
        values={k.strip().lower():v.strip().lower() for k,v in pairs}
        color=values.get("color")
        background=values.get("background-color")
        if color and color==background and color in {"black","white","#000","#fff","#000000","#ffffff","red","blue","green"}:
            emit(add,evaluated,"U03",path,item.line,"Inline foreground and background use identical literal colors.","Check computed contrast and ensure text remains readable.")
