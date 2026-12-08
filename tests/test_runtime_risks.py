import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

def hits(rule,files,skipped=0):
    report=scan(Snapshot(files,set(files),skipped))
    return next(r["findings"] for r in report["rules"] if r["id"]==rule)

CASES=[
    ("S14","app.py",'@app.get("/api/users/<int:uid>")\ndef user(uid):\n    return User.query.get(uid).to_dict()','@app.get("/api/users/<int:uid>")\ndef user(uid):\n    return User.query.filter_by(id=uid,owner_id=current_user.id).first()'),
    ("S38","app.py",'@app.post("/increment")\ndef increment():\n    global count\n    count += 1','@app.post("/increment")\ndef increment():\n    global count\n    with lock:\n        count += 1'),
    ("F14","app.py",'@app.post("/api/users")\ndef create():\n    db.session.add(User(email="demo"))\n    db.session.add(User(email="demo"))','@app.post("/api/users")\ndef create():\n    db.session.add(User(email="demo"))\n    db.session.add(User(email="other"))'),
    ("C09","app.py",'@app.get("/api/items")\ndef items():\n    return requests.get(url,timeout=5)','@app.get("/api/items")\ndef items():\n    try:\n        return requests.get(url,timeout=5)\n    except requests.RequestException:\n        return "error",502'),
    ("F09","client.js",'fetch("/api/items").then(render);','fetch("/api/items").then(render).catch(showError);'),
]
@pytest.mark.parametrize("rid,path,bad,good",CASES)
@pytest.mark.parametrize("positive",[True,False])
def test_risks(rid,path,bad,good,positive):
    assert bool(hits(rid,{path:bad if positive else good})) is positive

def test_relationship():
    files={"app.py":'class User(db.Model):\n    posts=db.relationship("Post",back_populates="owner")\nclass Post(db.Model):\n    id=db.Column(db.Integer)'}
    assert hits("F12",files)
    files["app.py"]+='\n    owner=db.relationship("User",back_populates="posts")'
    assert not hits("F12",files)

def test_ambiguous_model():
    files={"a.py":'class User(db.Model):\n    posts=db.relationship("Post",back_populates="owner")\nclass Post(db.Model):\n    id=db.Column(db.Integer)',"b.py":"class Post(db.Model):\n    pass"}
    assert not hits("F12",files)

def test_navigation():
    files={"a.html":'<nav id="main"><a href="/home">Home</a></nav>',"b.html":'<nav id="main"><a href="/about">About</a></nav>'}
    assert len(hits("U08",files))==2
    files["b.html"]=files["a.html"]
    assert not hits("U08",files)

def test_error_template():
    files={"app.py":'from flask import Flask\napp=Flask(__name__)\n@app.get("/")\ndef index():\n    return "ok"',"templates/404.html":"Not found"}
    assert hits("U09",files)
    files["app.py"]+='\n@app.errorhandler(404)\ndef not_found(error):\n    return "not found",404'
    assert not hits("U09",files)

def test_skipped_error_inventory():
    files={"app.py":'from flask import Flask\napp=Flask(__name__)\n@app.get("/")\ndef index():\n    return "ok"',"templates/404.html":"Not found"}
    assert not hits("U09",files,1)
