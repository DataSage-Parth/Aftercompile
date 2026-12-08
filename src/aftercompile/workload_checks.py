"""Narrow maintainability and workload signals, not runtime measurements."""
import ast
from pathlib import PurePosixPath
from .performance import dotted, loop_calls

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
LOOPS = (ast.For, ast.AsyncFor, ast.While)

def emit(add, evaluated, rid, path, line, message, fix):
    evaluated.add(rid)
    add(rid, path, line, "medium", message, fix, "low")

def keyword(call, key):
    return next((kw.value for kw in call.keywords if kw.arg == key), None)

def constant(node):
    return node.value if isinstance(node, ast.Constant) else None

def route(node):
    return isinstance(node, FUNCTIONS) and any(
        isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
        and d.func.attr in {"route", "get", "post", "put", "delete", "patch"}
        for d in node.decorator_list)

def scoped_calls(node):
    stack = list(node.body)
    while stack:
        child = stack.pop()
        if isinstance(child, FUNCTIONS + (ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(child, ast.Call):
            yield child
        stack.extend(ast.iter_child_nodes(child))

def review_route(path, node, evaluated, add):
    if not route(node):
        return
    for call in scoped_calls(node):
        name = dotted(call.func)
        if name in {"subprocess.run", "subprocess.check_output", "os.system"}:
            emit(add,evaluated,"P12",path,call.lineno,"A request handler invokes a potentially expensive external process.","Measure request latency and consider moving expensive work to a bounded background worker.")
        if name in {"db.create_all", "db.drop_all"}:
            emit(add,evaluated,"C16",path,call.lineno,"A request handler performs database schema management.","Separate schema lifecycle management from ordinary request handling.")

def review_call(path, call, evaluated, add):
    name = dotted(call.func)
    if name in {"sqlalchemy.create_engine", "create_engine"}:
        pool = keyword(call,"poolclass")
        if dotted(pool).split(".")[-1] == "NullPool":
            emit(add,evaluated,"P15",path,call.lineno,"SQLAlchemy engine explicitly disables connection pooling.","Confirm pooling requirements and database connection budgets; NullPool can be intentional.")
    if name in {"send_file", "flask.send_file", "send_from_directory", "flask.send_from_directory"}:
        age = keyword(call,"max_age")
        if isinstance(age,ast.Constant) and age.value == 0:
            emit(add,evaluated,"P25",path,call.lineno,"File response explicitly sets a zero cache lifetime.","Review asset freshness and privacy requirements before enabling caching.")
    if name in {"json.dumps", "json.dump"}:
        indent = constant(keyword(call,"indent"))
        if type(indent) is int and indent >= 8:
            emit(add,evaluated,"P32",path,call.lineno,"JSON serialization uses unusually large indentation.","Use compact serialization for network payloads if readability is not needed.")
    if name.endswith(".add_job"):
        seconds = constant(keyword(call,"seconds"))
        if type(seconds) in (int,float) and 0 < seconds < 2:
            emit(add,evaluated,"P28",path,call.lineno,"Scheduled job interval is shorter than two seconds.","Measure job duration and costs; choose a safe interval and concurrency limit.")

def review_loop(path, node, evaluated, add):
    if not isinstance(node,ast.While) or constant(node.test) is not True:
        return
    for call in loop_calls(node):
        if dotted(call.func) in {"client.responses.create","client.chat.completions.create"}:
            emit(add,evaluated,"P33",path,call.lineno,"AI call occurs in a literal unbounded while loop; spending limits are not established.","Verify cancellation, request budgets and provider spending safeguards.")

def review_naming(path, tree, evaluated, add):
    for node in tree.body:
        if isinstance(node,ast.ClassDef) and node.name.islower() and not node.name.startswith("_"):
            emit(add,evaluated,"C08",path,node.lineno,"Public class name is all lowercase, contrary to conventional Python class naming.","Check the project's naming conventions and preserve public compatibility.")

def scan_workload_python(path,tree,evaluated,add):
    review_naming(path,tree,evaluated,add)
    for node in ast.walk(tree):
        if route(node):
            review_route(path,node,evaluated,add)
        elif isinstance(node,ast.Call):
            review_call(path,node,evaluated,add)
        elif isinstance(node,ast.While):
            review_loop(path,node,evaluated,add)

def module_name(path):
    p = PurePosixPath(path)
    parts = list(p.with_suffix("").parts)
    if parts and parts[0] == "src":
        parts.pop(0)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)

def local_imports(path,tree,modules):
    package = module_name(path)
    if not path.endswith("/__init__.py"):
        package = package.rpartition(".")[0]
    edges = []
    for node in tree.body:
        if isinstance(node,ast.Import):
            targets = [a.name for a in node.names]
        elif isinstance(node,ast.ImportFrom):
            if node.level:
                parts = package.split(".") if package else []
                if node.level > len(parts):
                    continue
                prefix = ".".join(parts[:len(parts)-node.level+1])
                base = ".".join(x for x in (prefix,node.module) if x)
            else:
                base = node.module or ""
            targets = [base+"."+a.name for a in node.names]
            if not any(t in modules for t in targets):
                targets = [base]
        else:
            continue
        edges.extend((modules[t],node.lineno) for t in targets if t in modules and modules[t] != path)
    return edges

def scan_cycles(source,skipped,evaluated,add):
    if skipped:
        return
    trees = {}
    for path,text in source.items():
        if path.endswith(".py"):
            try:
                trees[path] = ast.parse(text)
            except (SyntaxError,ValueError,RecursionError):
                continue
    groups = {}
    for path in trees:
        groups.setdefault(module_name(path),[]).append(path)
    modules = {name:paths[0] for name,paths in groups.items() if name and len(paths)==1}
    graph = {path:local_imports(path,tree,modules) for path,tree in trees.items()}
    evaluated.add("C13")
    for path,edges in graph.items():
        for target,line in edges:
            if any(other == path for other,_ in graph.get(target,[])):
                emit(add,evaluated,"C13",path,line,"Two local modules import one another at module scope.","Check initialization order and move shared definitions to a separate module if necessary.")
