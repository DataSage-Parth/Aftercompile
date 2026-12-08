"""Offline exact-version advisory matching; imported evidence is untrusted."""
import json
import re
from datetime import date
from pathlib import PurePosixPath

PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([A-Za-z0-9][A-Za-z0-9._+-]*)$")
TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/+~-]{0,199}$")

def normalized(ecosystem,name):
    return re.sub(r"[-_.]+","-",name).lower() if ecosystem=="PyPI" else name

def validate(data):
    if not isinstance(data,dict) or data.get("schema_version")!=1:
        raise ValueError("Expected advisory schema version 1")
    stamp=data.get("as_of")
    if not isinstance(stamp,str):
        raise ValueError("Advisory date required")
    date.fromisoformat(stamp)
    records=data.get("advisories")
    if not isinstance(records,list) or len(records)>10000:
        raise ValueError("Invalid advisory records")
    index={}
    for row in records:
        if not isinstance(row,dict) or row.get("ecosystem") not in {"PyPI","npm"}:
            raise ValueError("Invalid advisory ecosystem")
        for key in ("name","version","id"):
            value=row.get(key)
            if not isinstance(value,str) or not TOKEN.fullmatch(value):
                # Scoped npm names have a leading @.
                if not (key=="name" and isinstance(value,str) and value.startswith("@") and TOKEN.fullmatch(value[1:])):
                    raise ValueError("Invalid advisory field")
        key=(row["ecosystem"],normalized(row["ecosystem"],row["name"]),row["version"])
        index.setdefault(key,set()).add(row["id"])
    return stamp,index

def python_pins(text):
    for line_number,line in enumerate(text.splitlines(),1):
        match=PIN.fullmatch(line.split("#",1)[0].strip())
        if match:
            yield match[1],match[2],line_number

def npm_pins(text):
    try:
        data=json.loads(text)
    except (ValueError,RecursionError):
        return
    packages=data.get("packages",{}) if isinstance(data,dict) else {}
    if not isinstance(packages,dict):
        return
    for location,entry in packages.items():
        if "node_modules/" not in location or not isinstance(entry,dict) or entry.get("link"):
            continue
        name=entry.get("name",location.rsplit("node_modules/",1)[-1])
        version=entry.get("version")
        if isinstance(name,str) and isinstance(version,str):
            yield name,version,1

def match_advisories(snapshot,data,evaluated,add):
    stamp,index=validate(data)
    for path,text in snapshot.files.items():
        p=PurePosixPath(path)
        if {"tests","examples"} & set(p.parts):
            continue
        if p.name=="requirements.txt" or (p.name.startswith("requirements-") and p.suffix==".txt"):
            ecosystem,records="PyPI",python_pins(text)
        elif p.name in {"package-lock.json","npm-shrinkwrap.json"}:
            ecosystem,records="npm",npm_pins(text)
        else:
            continue
        for name,version,line in records:
            matches=index.get((ecosystem,normalized(ecosystem,name),version),set())
            if matches:
                evaluated.add("S51")
                # Do not echo untrusted advisory text or dependency values.
                add("S51",path,line,"high","Exact dependency version matches a user-supplied dated advisory record; authenticity and applicability are unverified.","Confirm the advisory with its authoritative source and test a supported patched version.","medium","imported_advisory")
    return {"as_of":stamp,"records":sum(len(v) for v in index.values()),"limitations":"User-supplied exact-version records only; no network, range resolution, database completeness or authenticity verification. No match remains unverified."}
