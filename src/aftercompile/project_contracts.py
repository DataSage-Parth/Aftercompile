"""Explicit project contracts checked against bounded static inventories."""
import ast
from pathlib import PurePosixPath
from .source import safe_name, excluded
from .routes import JS, collect_routes, request_calls, route_matches

METHODS={"GET","POST","PUT","PATCH","DELETE"}
KINDS={"crud","readme_claim","layout","forbidden_import","ui_feature"}

def text(value):
    return isinstance(value,str) and 0<len(value)<=500 and not any(ord(c)<32 for c in value)

def local_path(value):
    return text(value) and safe_name(value) and not excluded(value) and str(PurePosixPath(value))==value

def endpoint(item):
    return isinstance(item,dict) and text(item.get("path")) and item["path"].startswith("/") and isinstance(item.get("method"),str) and item["method"] in METHODS

def validate_crud(row):
    operations=row.get("operations")
    if not isinstance(operations,dict) or set(operations)!={"create","read","update","delete"}:
        raise ValueError("CRUD contract requires four operations")
    expected={"create":{"POST"},"read":{"GET"},"update":{"PUT","PATCH"},"delete":{"DELETE"}}
    if any(not endpoint(v) or v["method"] not in expected[k] for k,v in operations.items()):
        raise ValueError("Invalid CRUD operation")

def validate_file_contract(row,anchor):
    if not local_path(row.get("required_file")):
        raise ValueError("Invalid required file")
    if row["kind"]=="readme_claim":
        if PurePosixPath(anchor).name.lower() not in {"readme.md","readme.txt","readme"}:
            raise ValueError("README claim must point to README")
        if type(row.get("line")) is not int or row["line"]<1:
            raise ValueError("README claim requires a positive line number")

def validate_contract(row,names):
    if not isinstance(row,dict) or not isinstance(row.get("kind"),str) or row["kind"] not in KINDS:
        raise ValueError("Invalid contract kind")
    anchor=row.get("anchor")
    if not local_path(anchor) or anchor not in names:
        raise ValueError("Contract anchor must be a supplied file")
    kind=row["kind"]
    if kind=="crud":
        validate_crud(row)
    elif kind in {"layout","readme_claim"}:
        validate_file_contract(row,anchor)
    elif kind=="forbidden_import":
        if not anchor.endswith(".py") or not text(row.get("module")) or not all(part.isidentifier() for part in row["module"].split(".")):
            raise ValueError("Invalid import boundary")
    elif kind=="ui_feature":
        if PurePosixPath(anchor).suffix.lower() not in JS or not endpoint(row):
            raise ValueError("Invalid client API contract")

def validate(data,names):
    if not isinstance(data,dict) or data.get("schema_version")!=1:
        raise ValueError("Invalid project contract schema")
    rows=data.get("contracts")
    if not isinstance(rows,list) or not 1<=len(rows)<=500:
        raise ValueError("Provide 1 to 500 contracts")
    for row in rows:
        validate_contract(row,names)
    return rows

def missing_route(routes,item):
    # Exact declared route pattern, not a sample URL.
    return not any(r.path==item["path"] and item["method"] in r.methods for r in routes)

def check_import(text_value,module):
    try:
        tree=ast.parse(text_value)
    except (SyntaxError,ValueError,RecursionError):
        return []
    result=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            names=[i.name for i in node.names]
        elif isinstance(node,ast.ImportFrom) and not node.level and node.module:
            names=[node.module]
        else:
            continue
        if any(n==module or n.startswith(module+".") for n in names):
            result.append(node.lineno)
    return result

def apply_contracts(snapshot,data,evaluated,add):
    rows=validate(data,snapshot.names)
    source={p:t for p,t in snapshot.files.items() if not {"tests","examples"} & set(PurePosixPath(p).parts)}
    routes,complete=collect_routes(source)
    complete=complete and not snapshot.skipped
    flagged=0
    def flag(rid,path,line,message,fix):
        nonlocal flagged
        evaluated.add(rid)
        flagged+=1
        add(rid,path,line,"medium",message,fix,"medium","declared_contract")
    for row in rows:
        kind,anchor=row["kind"],row["anchor"]
        if anchor not in snapshot.files:
            continue
        if kind=="crud" and complete:
            for operation,item in row["operations"].items():
                if missing_route(routes,item):
                    flag("F19",anchor,1,"Required "+operation+" route is absent from the supported Flask route inventory.","Verify route registration and implement or revise the declared CRUD requirement.")
        elif kind=="layout" and not snapshot.skipped:
            if row["required_file"] not in snapshot.names:
                flag("C22",anchor,1,"Required project-layout file is missing from the supplied inventory.","Check the declared project structure and restore the required file or revise the layout contract.")
        elif kind=="readme_claim" and not snapshot.skipped:
            lines=snapshot.files[anchor].splitlines()
            line=row["line"]
            if line>len(lines) or not lines[line-1].strip():
                raise ValueError("README anchor line is absent or blank")
            if row["required_file"] not in snapshot.names:
                flag("V20",anchor,line,"Declared README feature evidence file is absent from the supplied inventory.","Verify the feature claim and restore its required implementation evidence or update the documentation.")
        elif kind=="forbidden_import":
            for line in check_import(snapshot.files[anchor],row["module"]):
                flag("V12",anchor,line,"Absolute import violates the supplied architecture boundary.","Review the architecture contract and route access through the intended dependency boundary.")
        elif kind=="ui_feature" and complete:
            calls=[line for url,method,line in request_calls(snapshot.files[anchor]) if url==row["path"] and method==row["method"]]
            matches=[(r,route_matches(r.path,row["path"])) for r in routes]
            if calls and not any(match is None for _,match in matches) and not any(match and row["method"] in r.methods for r,match in matches):
                flag("V13",anchor,calls[0],"Declared UI feature calls an API without a compatible recognized backend route.","Verify proxies and dynamic registration and implement the required backend behavior.")
    return {"contract_count":len(rows),"flagged_contract_checks":flagged,"limitations":"User-declared contracts only. Missing evidence is limited to the supplied inventory; contract accuracy, dynamic behavior and successful feature implementation are not independently established."}
