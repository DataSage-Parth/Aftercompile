"""Remaining static review signals and explicit, redacted evidence comparisons."""
import ast
import json
import re
from datetime import date
from pathlib import PurePosixPath
from .source import safe_name
from .advisories import normalized

def emit(add,evaluated,rid,path,line,message,fix,kind="heuristic"):
    evaluated.add(rid)
    add(rid,path,line,"medium",message,fix,"low" if kind=="heuristic" else "medium",kind)

def public_functions(tree):
    return [n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and not n.name.startswith("_") and not n.decorator_list]

def scan_design_signals(path,tree,evaluated,add):
    functions=public_functions(tree)
    snake=[n for n in functions if re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+",n.name)]
    camel=[n for n in functions if re.fullmatch(r"[a-z][a-zA-Z0-9]*",n.name) and any(c.isupper() for c in n.name)]
    if snake and camel:
        emit(add,evaluated,"C15",path,camel[0].lineno,"Module mixes snake_case and camelCase public function names.","Review project naming conventions and preserve public API compatibility.")
    for node in tree.body:
        if not isinstance(node,ast.ClassDef) or node.bases or node.keywords or node.decorator_list:
            continue
        methods=[m for m in node.body if isinstance(m,ast.FunctionDef)]
        if len(methods)!=1 or len(node.body)!=1:
            continue
        method=methods[0]
        if method.decorator_list or len(method.body)!=1 or not isinstance(method.body[0],ast.Return):
            continue
        value=method.body[0].value
        if isinstance(value,ast.Call) and isinstance(value.func,ast.Name) and all(isinstance(arg,ast.Name) for arg in value.args) and not value.keywords:
            params=[arg.arg for arg in method.args.args]
            if params and params[0]=="self" and [arg.id for arg in value.args]==params[1:] and not (method.args.vararg or method.args.kwarg or method.args.kwonlyargs or method.args.posonlyargs or method.args.defaults):
                emit(add,evaluated,"V11",path,node.lineno,"A single-method class only forwards its arguments to a function.","Confirm whether the abstraction provides a needed interface, injection point or future extension before simplifying.")

def package_names(path,text,ecosystem):
    base=PurePosixPath(path).name
    if ecosystem=="PyPI" and (base=="requirements.txt" or (base.startswith("requirements-") and base.endswith(".txt"))):
        for line_number,line in enumerate(text.splitlines(),1):
            spec=line.split("#",1)[0].strip()
            match=re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*(?:==|>=|<=|~=|!=|>|<)\s*[A-Za-z0-9._+*,<>=!~ -]+)?",spec)
            if match:
                yield normalized(ecosystem,match[1]),line_number
    elif ecosystem=="npm" and base=="package.json":
        try:
            data=json.loads(text)
        except (ValueError,RecursionError):
            return
        if isinstance(data,dict):
            for key in ("dependencies","devDependencies","optionalDependencies"):
                entries=data.get(key)
                if isinstance(entries,dict):
                    for name,value in entries.items():
                        if isinstance(value,str) and not value.startswith(("file:","git:","git+","http:","https:","workspace:","npm:")):
                            yield name,1

def is_name(value):
    return isinstance(value,str) and bool(re.fullmatch(r"@?[A-Za-z0-9][A-Za-z0-9._/-]{0,199}",value))

def is_count(value):
    return type(value) is int and 0<=value<=10**12

def fields(row,keys,check):
    if not all(check(row.get(k)) for k in keys):
        raise ValueError("Invalid review evidence fields")

KINDS={"frontend_auth","history_secret","registry_missing","dependency_usage","complexity_budget","loading_state","empty_state","backup_restore"}

def validate_history(row):
    if not isinstance(row.get("commit"),str) or not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}",row["commit"]):
        raise ValueError("History evidence requires full commit ID")
    if type(row.get("line")) is not int or not 1<=row["line"]<=10**9:
        raise ValueError("Invalid history line")
    if row.get("redacted") is not True or set(row)-{"kind","path","commit","line","redacted"}:
        raise ValueError("History evidence must contain metadata only")

def validate_package(row):
    if row.get("ecosystem") not in ("PyPI","npm") or not is_name(row.get("name")):
        raise ValueError("Invalid package evidence")
    if row["kind"]=="registry_missing" and row.get("status") not in ("not_found","found"):
        raise ValueError("Invalid registry observation")
    if row["kind"]=="dependency_usage":
        fields(row,("uses",),is_count)
        fields(row,("inventory_complete",),lambda v:type(v) is bool)

def validate_observation(row,names):
    if not isinstance(row,dict) or not isinstance(row.get("kind"),str) or row["kind"] not in KINDS:
        raise ValueError("Unknown review observation")
    kind,path=row["kind"],row.get("path")
    if not isinstance(path,str) or not safe_name(path) or len(path)>500 or (kind!="history_secret" and path not in names):
        raise ValueError("Invalid observation path")
    if kind=="history_secret":
        validate_history(row)
    elif kind in {"registry_missing","dependency_usage"}:
        validate_package(row)
    elif kind=="complexity_budget":
        fields(row,("max_decisions",),is_count)
        if not isinstance(row.get("function"),str) or not row["function"].isidentifier():
            raise ValueError("Invalid function name")
    elif kind=="frontend_auth":
        fields(row,("frontend_denied","server_returned_protected_data"),lambda v:type(v) is bool)
    elif kind in {"loading_state","empty_state"}:
        fields(row,("scenario_observed","feedback_visible"),lambda v:type(v) is bool)
    elif kind=="backup_restore":
        fields(row,("restore_tested","restore_succeeded"),lambda v:type(v) is bool)
        fields(row,("backup_age_hours","max_backup_age_hours"),is_count)

def validate_evidence(data,names):
    if not isinstance(data,dict) or data.get("schema_version")!=1 or not isinstance(data.get("as_of"),str):
        raise ValueError("Invalid review evidence schema")
    date.fromisoformat(data["as_of"])
    rows=data.get("observations")
    if not isinstance(rows,list) or not 1<=len(rows)<=2000:
        raise ValueError("Provide 1 to 2000 review observations")
    for row in rows:
        validate_observation(row,names)
    return rows

def review_package(snapshot,row,evaluated,add):
    path,kind=row["path"],row["kind"]
    if path not in snapshot.files:
        return
    ecosystem=row["ecosystem"]
    target=normalized(ecosystem,row["name"])
    lines=[line for name,line in package_names(path,snapshot.files[path],ecosystem) if name==target]
    if not lines:
        return
    if kind=="registry_missing" and row["status"]=="not_found":
        emit(add,evaluated,"S54",path,lines[0],"Declared package matches a supplied registry not-found observation.","Verify exact package identity, registry scope, network status and private registry configuration before removing it.","imported_observation")
    elif kind=="dependency_usage" and row["inventory_complete"] and row["uses"]==0:
        emit(add,evaluated,"C14",path,lines[0],"Declared package has zero uses in the supplied dependency usage inventory.","Review optional plugins, build scripts, dynamic imports and transitive requirements before removing it.","imported_observation")

def review_complexity(snapshot,row,evaluated,add):
    path=row["path"]
    if not path.endswith(".py") or path not in snapshot.files:
        return
    try:
        tree=ast.parse(snapshot.files[path])
    except (SyntaxError,ValueError,RecursionError):
        return
    candidates=[n for n in public_functions(tree) if n.name==row["function"]]
    if len(candidates)!=1:
        return
    node=candidates[0]
    decisions=sum(isinstance(n,(ast.If,ast.For,ast.AsyncFor,ast.While,ast.ExceptHandler,ast.IfExp,ast.Match)) for n in ast.walk(node))
    evaluated.add("C23")
    if decisions>row["max_decisions"]:
        emit(add,evaluated,"C23",path,node.lineno,"Function exceeds its explicitly supplied decision-count budget.","Review complexity against the feature requirements; simplify only where it improves correctness or maintainability.","declared_contract")

def apply_observations(snapshot,data,evaluated,add):
    rows=validate_evidence(data,snapshot.names)
    for row in rows:
        kind,path=row["kind"],row["path"]
        if kind=="history_secret":
            # Never read, store or print raw secret values or Git history.
            evaluated.add("S20")
            add("S20","(git history)",1,"high","Redacted external history observation reports a possible secret in a historical commit.","Inspect the original local redacted history report, rotate exposed credentials and verify remediation.","medium","imported_history")
        elif kind in {"registry_missing","dependency_usage"}:
            review_package(snapshot,row,evaluated,add)
        elif kind=="complexity_budget":
            review_complexity(snapshot,row,evaluated,add)
        elif kind=="frontend_auth" and row["frontend_denied"] and row["server_returned_protected_data"]:
            emit(add,evaluated,"S13",path,1,"Supplied test observation reports that the frontend denied access but an unauthorized server response exposed protected data.","Reproduce with distinct test accounts and enforce authorization on the backend.","imported_observation")
        elif kind in {"loading_state","empty_state"} and row["scenario_observed"] and not row["feedback_visible"]:
            rid="F10" if kind=="loading_state" else "F11"
            emit(add,evaluated,rid,path,1,"Supplied UI test observation reports missing feedback in a loading or empty-data scenario.","Reproduce the specified scenario and provide accessible, appropriate feedback.","imported_observation")
        elif kind=="backup_restore" and (not row["restore_tested"] or not row["restore_succeeded"] or row["backup_age_hours"]>row["max_backup_age_hours"]):
            emit(add,evaluated,"D09",path,1,"Supplied backup observation exceeds the backup age budget or lacks a successful restore test.","Verify backup coverage, encryption, retention and restoration against recovery objectives.","imported_observation")
    return {"as_of":data["as_of"],"observations":len(rows),"limitations":"Externally supplied observations are not independently authenticated or executed. No matching issue does not prove absence. Historical findings are aggregated and raw secrets and commit IDs are not emitted."}
