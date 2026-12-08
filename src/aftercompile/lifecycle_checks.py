"""Conservative signals for lifecycle, data handling and local API resolution."""
import ast
from pathlib import PurePosixPath
from .performance import dotted
from .vibe import FUNCTIONS, is_route

def emit(add,evaluated,rid,path,line,message,fix):
    evaluated.add(rid)
    add(rid,path,line,"medium",message,fix,"low")

def call_name(node):
    return dotted(node.func) if isinstance(node,ast.Call) else ""

def const(node):
    return node.value if isinstance(node,ast.Constant) else None

def review_monitoring(path,node,evaluated,add):
    if call_name(node)!="sentry_sdk.init":
        return
    for kw in node.keywords:
        if kw.arg=="dsn" and isinstance(kw.value,ast.Constant) and kw.value.value in {"",None}:
            emit(add,evaluated,"D12",path,node.lineno,"Error monitoring is initialized with an empty or null DSN.","Verify the effective production monitoring configuration and test alert delivery.")

def review_privacy(path,node,evaluated,add):
    if call_name(node)!="sentry_sdk.init":
        return
    for kw in node.keywords:
        if kw.arg=="send_default_pii" and const(kw.value) is True:
            emit(add,evaluated,"D21",path,node.lineno,"Error monitoring explicitly enables default personal-information collection.","Review consent, necessity, redaction, retention and access policies before enabling this option.")

def review_types(path,node,evaluated,add):
    if not isinstance(node,ast.BinOp) or not isinstance(node.op,ast.Add):
        return
    if not isinstance(node.left,ast.Constant) or not isinstance(node.right,ast.Constant):
        return
    left,right=node.left.value,node.right.value
    if (isinstance(left,str) and type(right) in (int,float)) or (isinstance(right,str) and type(left) in (int,float)):
        emit(add,evaluated,"C17",path,node.lineno,"Addition combines incompatible literal string and numeric operands.","Validate and convert operands to the intended type before addition.")

def review_mock(path,node,evaluated,add):
    if not is_route(node):
        return
    for statement in node.body:
        if not isinstance(statement,ast.Return):
            continue
        value=statement.value
        if isinstance(value,ast.Call) and call_name(value) in {"jsonify","flask.jsonify"}:
            value=value.args[0] if len(value.args)==1 and not value.keywords else None
        if not isinstance(value,ast.Dict):
            continue
        pairs={k.value:v for k,v in zip(value.keys,value.values) if isinstance(k,ast.Constant) and isinstance(k.value,str)}
        if const(pairs.get("mock")) is True and const(pairs.get("source"))=="live":
            emit(add,evaluated,"V05",path,statement.lineno,"Literal API response labels mock data as live.","Clearly label synthetic data and verify production data provenance.")

def scan_lifecycle_python(path,tree,evaluated,add):
    for node in ast.walk(tree):
        if isinstance(node,ast.Call):
            review_monitoring(path,node,evaluated,add)
            review_privacy(path,node,evaluated,add)
        elif isinstance(node,ast.BinOp):
            review_types(path,node,evaluated,add)
        elif isinstance(node,FUNCTIONS):
            review_mock(path,node,evaluated,add)

def scan_local_api(source,skipped,evaluated,add):
    if skipped:
        return
    trees={}
    for path,text in source.items():
        if not path.endswith(".py"):
            continue
        try:
            trees[path]=ast.parse(text)
        except (SyntaxError,ValueError,RecursionError):
            continue
    for path,tree in trees.items():
        imports={}
        for node in tree.body:
            if isinstance(node,ast.ImportFrom) and node.level==1 and node.module and "." not in node.module:
                target=str(PurePosixPath(path).parent/(node.module+".py"))
                other=trees.get(target)
                if other is None:
                    continue
                # Only simple modules with an explicit literal __all__ contract.
                exported=None
                for stmt in other.body:
                    if isinstance(stmt,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="__all__" for t in stmt.targets) and isinstance(stmt.value,(ast.List,ast.Tuple)):
                        if all(isinstance(v,ast.Constant) and isinstance(v.value,str) for v in stmt.value.elts):
                            exported={v.value for v in stmt.value.elts}
                if exported is not None:
                    declared={n.name for n in other.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
                    for stmt in other.body:
                        if isinstance(stmt,ast.Assign):
                            declared.update(t.id for t in stmt.targets if isinstance(t,ast.Name))
                        elif isinstance(stmt,ast.AnnAssign) and isinstance(stmt.target,ast.Name):
                            declared.add(stmt.target.id)
                    # Unknown module-level statements may provide additional bindings.
                    if any(not isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Assign,ast.AnnAssign,ast.Expr)) for n in other.body) or '__getattr__' in declared:
                        continue
                    for alias in node.names:
                        if alias.name!="*" and alias.name not in exported and alias.name not in declared:
                            imports[alias.asname or alias.name]=node.lineno
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id in imports:
                emit(add,evaluated,"V01",path,node.lineno,"Called relative import has no visible declaration or public export in the supported target module; dynamic bindings remain unresolved.","Confirm that the intended callable exists and is supported by the local module contract.")
