"""Measured source inventory sizes and optional user-supplied dependency policy."""
from datetime import date
from pathlib import PurePosixPath
from .advisories import normalized, python_pins, npm_pins

ASSET_DIRS={"static","public","assets"}
IMAGE_EXTENSIONS={".png",".jpg",".jpeg",".webp",".gif",".avif"}
BUNDLE_LIMIT=1024*1024
IMAGE_LIMIT=2*1024*1024

def scan_asset_sizes(snapshot,evaluated,add):
    for path,size in snapshot.sizes.items():
        p=PurePosixPath(path)
        if {"tests","examples"} & set(p.parts) or not ASSET_DIRS & set(p.parts[:-1]):
            continue
        if p.suffix.lower() in {".js",".mjs"} and (p.name.endswith(".min.js") or "assets" in p.parts):
            evaluated.add("P16")
            if size>BUNDLE_LIMIT:
                add("P16",path,1,"medium","Candidate JavaScript asset exceeds 1 MiB uncompressed.","Measure actual production transfer size and parse cost; consider code splitting.","medium","asset_size")
        if p.suffix.lower() in IMAGE_EXTENSIONS:
            evaluated.add("P17")
            if size>IMAGE_LIMIT:
                add("P17",path,1,"medium","Image asset exceeds 2 MiB on disk; optimization potential needs review.","Compare visual quality, dimensions and encoding against rendered usage; optimize appropriate assets.","medium","asset_size")

POLICY_TYPES={
    "unsupported_version":("S52","Exact version is marked unsupported by supplied dependency policy.","Verify the official support lifecycle and plan a tested upgrade."),
    "provenance_risk":("S53","Exact version is flagged for provenance review by supplied dependency policy.","Confirm package identity, publisher and integrity before installation."),
    "unlicensed":("D22","Exact version is flagged by supplied dependency licence policy.","Confirm the actual licence and distribution obligations before release."),
}
def validate_policy(data):
    if not isinstance(data,dict) or data.get("schema_version")!=1:
        raise ValueError("Invalid dependency policy schema")
    stamp=data.get("as_of")
    if not isinstance(stamp,str):
        raise ValueError("Policy date required")
    date.fromisoformat(stamp)
    rows=data.get("records")
    if not isinstance(rows,list) or len(rows)>10000:
        raise ValueError("Invalid dependency policy records")
    index={}
    for row in rows:
        if not isinstance(row,dict):
            raise ValueError("Invalid policy record")
        ecosystem=row.get("ecosystem")
        kind=row.get("kind")
        if ecosystem not in ("PyPI","npm") or not isinstance(kind,str) or kind not in POLICY_TYPES:
            raise ValueError("Invalid policy record type")
        for field in ("name","version"):
            value=row.get(field)
            if not isinstance(value,str) or not 0<len(value)<=200 or any(ord(c)<32 for c in value):
                raise ValueError("Invalid policy package field")
        key=(ecosystem,normalized(ecosystem,row["name"]),row["version"])
        index.setdefault(key,set()).add(kind)
    return stamp,index

def match_policy(snapshot,data,evaluated,add):
    stamp,index=validate_policy(data)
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
            for kind in sorted(index.get((ecosystem,normalized(ecosystem,name),version),())):
                rid,message,fix=POLICY_TYPES[kind]
                evaluated.add(rid)
                add(rid,path,line,"medium",message,fix,"medium","imported_policy")
    return {"as_of":stamp,"records":sum(len(v) for v in index.values()),"limitations":"Exact matching against user-provided policy only. Record authenticity, coverage, licence obligations and no-match outcomes remain unverified."}
