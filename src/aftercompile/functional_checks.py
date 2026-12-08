"""Bounded functional and deployment signals; no project execution."""
import ast
from pathlib import PurePosixPath
from .accessibility import Document, dynamic
from .routes import collect_routes, route_matches
from .performance import dotted

def emit(add,evaluated,rid,path,line,message,fix):
    evaluated.add(rid)
    add(rid,path,line,"medium",message,fix,"low")

def const(node):
    return node.value if isinstance(node,ast.Constant) else None

def call_name(node):
    return dotted(node.func) if isinstance(node,ast.Call) else ""

def keywords(call):
    return {kw.arg:kw.value for kw in call.keywords if kw.arg is not None}

def review_model(path,node,evaluated,add):
    if not isinstance(node,ast.ClassDef) or not any(dotted(b) in {"db.Model","models.Model"} for b in node.bases):
        return
    for stmt in node.body:
        if not isinstance(stmt,ast.Assign) or not isinstance(stmt.value,ast.Call):
            continue
        if call_name(stmt.value) not in {"db.Column","Column","mapped_column","db.mapped_column"}:
            continue
        names={t.id for t in stmt.targets if isinstance(t,ast.Name)}
        options=keywords(stmt.value)
        if names & {"email","username"} and const(options.get("unique")) is False:
            emit(add,evaluated,"F13",path,stmt.lineno,"Account identifier column explicitly disables uniqueness; other table constraints may exist.","Verify identity uniqueness requirements and effective database constraints.")
        if const(options.get("primary_key")) is True:
            continue
        if any(call_name(arg) in {"db.ForeignKey","ForeignKey"} for arg in stmt.value.args) and const(options.get("index")) is False:
            emit(add,evaluated,"P02",path,stmt.lineno,"Foreign-key column explicitly disables its column index.","Inspect actual query plans and existing composite indexes before adding an index.")

def review_delete(path,node,evaluated,add):
    if not isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
        return
    if not any(isinstance(d,ast.Call) and isinstance(d.func,ast.Attribute) and d.func.attr=="delete" for d in node.decorator_list):
        return
    for item in node.body:
        value=item.value if isinstance(item,ast.Expr) else None
        if not isinstance(value,ast.Call) or not isinstance(value.func,ast.Attribute) or value.func.attr!="delete":
            continue
        if dotted(value.func.value).endswith(".query") and not value.args and not value.keywords:
            emit(add,evaluated,"F15",path,item.lineno,"DELETE handler invokes an unfiltered ORM bulk delete directly.","Confirm intended deletion scope, authorization and transaction behavior; test that unrelated records survive.")

def review_literal_config(path,node,evaluated,add):
    if not isinstance(node,ast.Assign) or not isinstance(node.value,ast.Constant):
        return
    for target in node.targets:
        if not isinstance(target,ast.Subscript) or not dotted(target.value).endswith(".config"):
            continue
        if const(target.slice) in {"UPLOAD_FOLDER","LOG_FILE"} and isinstance(node.value.value,str) and node.value.value.startswith("/"):
            emit(add,evaluated,"C11",path,node.lineno,"Application configuration contains a fixed absolute storage path.","Check whether the path should be deployment-configurable.")

def scan_functional_python(path,tree,evaluated,add):
    for node in ast.walk(tree):
        review_model(path,node,evaluated,add)
        review_delete(path,node,evaluated,add)
        review_literal_config(path,node,evaluated,add)

def review_destructive(path,item,evaluated,add):
    if item.tag!="form" or dynamic(item):
        return
    attrs=item.attrs
    action=attrs.get("action") or ""
    if (attrs.get("method") or "").lower()!="post":
        return
    if not action.rstrip("/").endswith(("/delete","/remove")):
        return
    if any(k.startswith(("on","data-","@","v-")) for k in attrs):
        return
    emit(add,evaluated,"U10",path,item.line,"Destructive-looking POST form has no inline confirmation mechanism; external handlers are not resolved.","Confirm whether an explicit confirmation or undo is appropriate and test the actual interaction.")

def review_feedback(path,item,evaluated,add):
    if dynamic(item):
        return
    if item.tag=="progress" and not item.attrs.get("aria-label") and not item.attrs.get("aria-labelledby") and not item.attrs.get("id"):
        emit(add,evaluated,"U12",path,item.line,"Progress indicator has no visible naming association.","Give progress feedback an accessible name and verify its runtime state.")

def scan_functional_html(path,text,evaluated,add):
    doc=Document()
    doc.feed(text)
    doc.close()
    for item in doc.elements:
        review_destructive(path,item,evaluated,add)
        review_feedback(path,item,evaluated,add)

def scan_form_routes(source,skipped,evaluated,add):
    routes,complete=collect_routes(source)
    if not routes or not complete or skipped:
        return
    for path,text in source.items():
        if PurePosixPath(path).suffix.lower() not in {".html",".htm"}:
            continue
        doc=Document()
        doc.feed(text)
        doc.close()
        for item in doc.elements:
            if item.tag!="form" or dynamic(item):
                continue
            action=item.attrs.get("action") or ""
            if not action.startswith("/api/") or any(c in action for c in "?#{ }"):
                continue
            matches=[route_matches(r.path,action) for r in routes]
            if any(m is None for m in matches):
                continue
            evaluated.add("F03")
            if not any(matches):
                emit(add,evaluated,"F03",path,item.line,"Literal API form target has no matching route in the supported Flask inventory.","Verify intended backend integration, proxy routing and form submission behavior.")

def scan_project_configs(snapshot,evaluated,add):
    for path,text in snapshot.files.items():
        p=PurePosixPath(path)
        if {"tests","examples"} & set(p.parts):
            continue
        if p.name=="package.json":
            review_package(path,text,evaluated,add)

def review_package(path,text,evaluated,add):
    import json
    try:
        data=json.loads(text)
    except (ValueError,RecursionError):
        return
    if not isinstance(data,dict):
        return
    dependencies=data.get("dependencies",{})
    if isinstance(dependencies,dict) and {"react","vue","@angular/core"} <= set(dependencies):
        emit(add,evaluated,"V14",path,1,"Three major frontend frameworks appear in runtime dependencies.","Confirm that the combined stack is intentional, particularly in a migration or monorepo.")
