import zipfile
import pytest
from aftercompile.engine import scan
from aftercompile.source import load, Snapshot

def hits(rule,report):
    return next(r["findings"] for r in report["rules"] if r["id"]==rule)

@pytest.mark.parametrize("filename,rid,limit",[("public/app.min.js","P16",1024*1024),("static/hero.png","P17",2*1024*1024)])
@pytest.mark.parametrize("large",[True,False])
def test_asset_size(tmp_path,filename,rid,limit,large):
    path=tmp_path/filename
    path.parent.mkdir()
    path.write_bytes(b"x"*(limit+1 if large else 100))
    result=scan(load(tmp_path))
    assert bool(hits(rid,result)) is large

def test_zip_asset_size(tmp_path):
    path=tmp_path/"project.zip"
    with zipfile.ZipFile(path,"w",compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("project/public/hero.png",b"x"*(2*1024*1024+1))
    snapshot=load(path)
    assert snapshot.sizes["public/hero.png"]==2*1024*1024+1
    assert hits("P17",scan(snapshot))

def test_nonasset_excluded():
    snapshot=Snapshot({},{"examples/public/hero.png"},sizes={"examples/public/hero.png":4000000})
    assert not hits("P17",scan(snapshot))

def policy(kind):
    return {"schema_version":1,"as_of":"2026-01-01","records":[{"ecosystem":"PyPI","name":"demo_pkg","version":"1.0","kind":kind}]}

@pytest.mark.parametrize("kind,rid",[("unsupported_version","S52"),("provenance_risk","S53"),("unlicensed","D22")])
def test_policy(kind,rid):
    files={"requirements.txt":"Demo-Pkg==1.0"}
    assert hits(rid,scan(Snapshot(files,set(files)),policy=policy(kind)))[0]["evidence_kind"]=="imported_policy"

def test_unmatched_policy_not_verified():
    files={"requirements.txt":"demo-pkg==2.0"}
    report=scan(Snapshot(files,set(files)),policy=policy("unsupported_version"))
    assert next(r["status"] for r in report["rules"] if r["id"]=="S52")=="not_verified"

def test_invalid_policy():
    with pytest.raises(ValueError):
        scan(Snapshot({},set()),policy=policy("unknown"))
