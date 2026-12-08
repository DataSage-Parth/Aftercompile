"""Narrow cross-file and runtime-risk signals; no target imports or execution."""
import ast
import re
from pathlib import PurePosixPath
from .access import ROUTE, AUTH, ROLE, name, has_global_hook, has_local_guard, route_paths
from .accessibility import Document, dynamic, ancestors
from .performance import dotted
from .routes import JS, collect_routes, js_tokens
from .vibe import FUNCTIONS, is_route

def emit(add,evaluated,rid,path,line,message,fix):
    evaluated.add(rid)
    add(rid,path,line,"medium",message,fix,"low")

def literal(node):
    return node.value if isinstance(node,ast.Constant) else None

def call_name(node):
    return dotted(node.func) if isinstance(node,ast.Call) else ""

def review_object_lookup(path,node,hook,evaluated,add):
    decorators={name(d) for d in node.decorator_list}
    if not is_route(node) or hook or has_local_guard(node) or decorators-ROUTE-AUTH-ROLE:
        return
    parameters={arg.arg for arg in node.args.args+node.args.posonlyargs}
    if not parameters or not any("<" in p for p in route_paths(node)):
        return
    for stmt in node.body:
        if not isinstance(stmt,ast.Return):
            continue
        for call in ast.walk(stmt):
            if not isinstance(call,ast.Call) or not call_name(call).endswith((".query.get",".query.get_or_404")):
                continue
            if call.args and isinstance(call.args[0],ast.Name) and call.args[0].id in parameters:
                emit(add,evaluated,"S14",path,call.lineno,"Route returns an object lookup based on a route argument without a visible ownership check.","Review effective object-level authorization and test access using two distinct accounts.")

def review_shared_state(path,node,evaluated,add):
    if not is_route(node):
        return
    names={s for item in node.body if isinstance(item,ast.Global) for s in item.names}
    for stmt in node.body:
        if isinstance(stmt,ast.AugAssign) and isinstance(stmt.target,ast.Name) and stmt.target.id in names:
            emit(add,evaluated,"S38",path,stmt.lineno,"Request handler updates shared module-level state without a visible enclosing synchronization block.","Verify concurrency semantics and prefer transactional or properly synchronized state.")

def review_duplicate_inserts(path,node,evaluated,add):
    if not is_route(node):
        return
    last=None
    for stmt in node.body:
        value=stmt.value if isinstance(stmt,ast.Expr) else None
        if call_name(value)!="db.session.add" or len(value.args)!=1:
            last=None
            continue
        constructor=value.args[0]
        if not isinstance(constructor,ast.Call) or not isinstance(constructor.func,ast.Name):
            last=None
            continue
        if not constructor.keywords or constructor.args or any(k.arg is None or not isinstance(k.value,ast.Constant) for k in constructor.keywords):
            last=None
            continue
        key=(constructor.func.id,tuple(sorted((k.arg,repr(k.value.value)) for k in constructor.keywords)))
        if key==last:
            emit(add,evaluated,"F14",path,stmt.lineno,"Consecutive ORM additions construct separate objects with identical literal field values.","Confirm whether duplicate records are intended and verify uniqueness and idempotency constraints.")
        last=key

def review_errors(path,node,evaluated,add):
    if not is_route(node):
        return
    for stmt in node.body:
        value=stmt.value if isinstance(stmt,(ast.Assign,ast.Expr,ast.Return)) else None
        if call_name(value) in {"requests.get","requests.post","httpx.get","httpx.post"}:
            emit(add,evaluated,"C09",path,stmt.lineno,"Direct outbound HTTP call is not enclosed in local exception handling.","Verify global error handling and test timeout and connection failure paths.")

def scan_runtime_risks(path,tree,evaluated,add):
    hook=has_global_hook(tree)
    for node in ast.walk(tree):
        if isinstance(node,FUNCTIONS):
            review_object_lookup(path,node,hook,evaluated,add)
            review_shared_state(path,node,evaluated,add)
            review_duplicate_inserts(path,node,evaluated,add)
            review_errors(path,node,evaluated,add)

def scan_local_relationships(source,skipped,evaluated,add):
    if skipped:
        return
    models={}
    for path,text in source.items():
        if not path.endswith(".py"):
            continue
        try:
            tree=ast.parse(text)
        except (SyntaxError,ValueError,RecursionError):
            return
        for node in tree.body:
            if isinstance(node,ast.ClassDef) and len(node.bases)==1 and dotted(node.bases[0])=="db.Model":
                models.setdefault(node.name,[]).append((path,node))
    for entries in models.values():
        if len(entries)!=1:
            continue
        path,node=entries[0]
        for stmt in node.body:
            value=stmt.value if isinstance(stmt,(ast.Assign,ast.AnnAssign)) else None
            if call_name(value) not in {"db.relationship","relationship"} or not value.args:
                continue
            target=literal(value.args[0])
            back=next((literal(k.value) for k in value.keywords if k.arg=="back_populates"),None)
            if not isinstance(target,str) or not isinstance(back,str) or len(models.get(target,[]))!=1:
                continue
            _,other=models[target][0]
            names={n.id for s in other.body if isinstance(s,ast.Assign) for n in s.targets if isinstance(n,ast.Name)}
            names.update(s.target.id for s in other.body if isinstance(s,ast.AnnAssign) and isinstance(s.target,ast.Name))
            names.update(s.name for s in other.body if isinstance(s,FUNCTIONS))
            if back not in names and all(isinstance(s,(ast.Assign,ast.AnnAssign,ast.Expr,*FUNCTIONS)) for s in other.body):
                emit(add,evaluated,"F12",path,stmt.lineno,"Literal back_populates refers to a field not visibly declared on the unique local target model.","Verify ORM relationship configuration, including dynamic properties and inherited mappings.")

def scan_client_failures(source,evaluated,add):
    for path,text in source.items():
        if PurePosixPath(path).suffix.lower() not in JS:
            continue
        # Restrict to standalone, single-line chains; ignore comment and string tokens.
        tokens=js_tokens(text)
        for i,(token,start) in enumerate(tokens):
            if token!="fetch" or (i and tokens[i-1][0] in {".","await","return","="}):
                continue
            line=text.count("\n",0,start)+1
            tail=text[start:text.find("\n",start) if "\n" in text[start:] else len(text)]
            if re.fullmatch(r"fetch\([^;\n]+\)\.then\([^;\n]+\);?\s*",tail) and ".catch(" not in tail:
                if text[text.rfind("\n",0,start)+1:start].strip():
                    continue
                emit(add,evaluated,"F09",path,line,"Standalone fetch promise chain has no visible rejection handler.","Handle network rejections and non-success HTTP statuses; verify global error handling.")

def scan_navigation(source,evaluated,add):
    groups={}
    for path,text in source.items():
        if PurePosixPath(path).suffix.lower() not in {".html",".htm"}:
            continue
        doc=Document()
        doc.feed(text)
        doc.close()
        navs=[n for n in doc.elements if n.tag=="nav" and n.attrs.get("id") and not dynamic(n)]
        for nav in navs:
            links={n.attrs.get("href") for n in doc.elements if n.tag=="a" and not dynamic(n) and nav in ancestors(n)}
            links={v for v in links if isinstance(v,str) and v.startswith("/") and not v.startswith("//")}
            if links:
                groups.setdefault(nav.attrs["id"],[]).append((path,nav.line,frozenset(links)))
    for entries in groups.values():
        if len(entries)<2 or len({links for _,_,links in entries})<2:
            continue
        for path,line,_ in entries:
            emit(add,evaluated,"U08",path,line,"Static pages with the same named navigation landmark contain differing root-relative link sets.","Confirm intended role-specific or contextual navigation before standardizing links.")

def scan_error_templates(source,names,skipped,evaluated,add):
    if skipped or not any(PurePosixPath(p).name=="404.html" and "templates" in PurePosixPath(p).parts for p in names):
        return
    routes,complete=collect_routes(source)
    if not routes or not complete:
        return
    for path,text in source.items():
        if not path.endswith(".py"):
            continue
        try:
            tree=ast.parse(text)
        except (SyntaxError,ValueError,RecursionError):
            return
        if any(isinstance(n,ast.Call) and name(n.func) in {"errorhandler","register_error_handler","app_errorhandler"} for n in ast.walk(tree)):
            return
    emit(add,evaluated,"U09",routes[0].file,routes[0].line,"A conventional 404 template exists but no recognized error-handler registration is visible.","Verify that the intended custom error page is actually served with HTTP 404.")
