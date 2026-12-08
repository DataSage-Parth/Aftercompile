"""Additional narrowly scoped integrity and functional review signals."""
import ast
import re
from pathlib import PurePosixPath
from .performance import dotted
from .accessibility import Document, dynamic
from .vibe import FUNCTIONS, is_route, scoped_nodes

def emit(add,evaluated,rid,path,line,message,fix):
    evaluated.add(rid)
    add(rid,path,line,"medium",message,fix,"low")

def scan_integrity_configs(snapshot,evaluated,add):
    for path,text in snapshot.files.items():
        p=PurePosixPath(path)
        if {"tests","examples"} & set(p.parts):
            continue
        if p.parts[:2]==(".github","workflows") and p.suffix in {".yml",".yaml"}:
            for match in re.finditer(r"(?m)^\s*permissions:\s*write-all\s*(?:#.*)?$",text):
                emit(add,evaluated,"S58",path,text.count("\n",0,match.start())+1,"CI workflow requests unrestricted write permissions.","Restrict workflow token permissions to the operations actually needed.")

def literal_keys(node):
    if not isinstance(node,ast.Dict) or not node.keys:
        return None
    if not all(isinstance(k,ast.Constant) and isinstance(k.value,str) for k in node.keys):
        return None
    return frozenset(k.value for k in node.keys)

def review_response(path,node,evaluated,add):
    if not is_route(node):
        return
    shapes=[]
    for item in scoped_nodes(node):
        if not isinstance(item,ast.Return):
            continue
        value=item.value
        if isinstance(value,ast.Tuple) and len(value.elts)==2:
            status=value.elts[1]
            if not isinstance(status,ast.Constant) or type(status.value) is not int or not 200<=status.value<300:
                continue
            value=value.elts[0]
        keys=literal_keys(value)
        if keys:
            shapes.append(keys)
    if len(set(shapes))>1:
        emit(add,evaluated,"C21",path,node.lineno,"Successful branches return different literal response field sets.","Check the declared API contract; intentional variant schemas should be documented and tested.")

def review_division(path,node,evaluated,add):
    if not isinstance(node,ast.BinOp) or not isinstance(node.op,(ast.Div,ast.FloorDiv,ast.Mod)):
        return
    if isinstance(node.right,ast.Constant) and type(node.right.value) in (int,float) and node.right.value==0:
        emit(add,evaluated,"F20",path,node.lineno,"Arithmetic expression has a literal zero divisor.","Correct the expression and add zero-denominator boundary tests.")

def scan_integrity_python(path,tree,evaluated,add):
    for node in ast.walk(tree):
        if isinstance(node,FUNCTIONS):
            review_response(path,node,evaluated,add)
        elif isinstance(node,ast.BinOp):
            review_division(path,node,evaluated,add)

def scan_input_handlers(path,text,evaluated,add):
    doc=Document()
    doc.feed(text)
    doc.close()
    for item in doc.elements:
        if item.tag!="input" or dynamic(item) or (item.attrs.get("type") or "").lower()!="search":
            continue
        handler=item.attrs.get("oninput") or ""
        if re.fullmatch(r"\s*fetch\s*\([^;]*\)\s*;?\s*",handler):
            emit(add,evaluated,"P23",path,item.line,"Search input directly invokes fetch on input events; no debounce is visible.","Measure request frequency and debounce or cancel superseded searches where appropriate.")

def scan_migrations(source,names,skipped,evaluated,add):
    if skipped or any("migrations" in PurePosixPath(p).parts or PurePosixPath(p).name=="alembic.ini" for p in names):
        return
    for path,text in source.items():
        if not path.endswith(".py"):
            continue
        try:
            tree=ast.parse(text)
        except (SyntaxError,ValueError,RecursionError):
            continue
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and dotted(node.func)=="db.create_all":
                emit(add,evaluated,"D08",path,node.lineno,"Schema creation call is present but no conventional migration files are supplied.","Verify schema evolution and migration history; create_all alone does not migrate existing tables.")
