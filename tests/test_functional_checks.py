import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

CASES=[
    ("F13","app.py","class User(db.Model):\n    email=db.Column(db.String,unique=False)","class User(db.Model):\n    email=db.Column(db.String,unique=True)"),
    ("P02","app.py","class Item(db.Model):\n    owner=db.Column(db.Integer,db.ForeignKey('user.id'),index=False)","class Item(db.Model):\n    owner=db.Column(db.Integer,db.ForeignKey('user.id'),index=True)"),
    ("F15","app.py",'@app.delete("/api/users")\ndef remove():\n    User.query.delete()','@app.delete("/api/users")\ndef remove():\n    User.query.filter_by(id=uid).delete()'),
    ("C11","app.py",'app.config["UPLOAD_FOLDER"]="/srv/uploads"','app.config["UPLOAD_FOLDER"]=settings.upload_folder'),
    ("U10","index.html",'<form method="post" action="/users/delete"></form>','<form method="post" action="/users/delete" onsubmit="return confirmDelete()"></form>'),
    ("U12","index.html","<progress></progress>",'<progress aria-label="Uploading"></progress>'),
    ("V14","package.json",'{"dependencies":{"react":"1","vue":"1","@angular/core":"1"}}','{"dependencies":{"vue":"1"}}'),
]

def hits(rule,files,skipped=0):
    result=scan(Snapshot(files,set(files),skipped))
    return next(r["findings"] for r in result["rules"] if r["id"]==rule)

@pytest.mark.parametrize("rule,path,bad,good",CASES)
@pytest.mark.parametrize("positive",[True,False])
def test_functional(rule,path,bad,good,positive):
    assert bool(hits(rule,{path:bad if positive else good})) is positive

APP='from flask import Flask\napp=Flask(__name__)\n@app.post("/api/save")\ndef save():\n    return "ok"'

def test_form_missing_route():
    assert hits("F03",{"app.py":APP,"index.html":'<form action="/api/missing"></form>'})

def test_form_existing_route():
    assert not hits("F03",{"app.py":APP,"index.html":'<form action="/api/save" method="post"></form>'})

def test_form_unresolved_inventory():
    assert not hits("F03",{"app.py":APP,"index.html":'<form action="/api/missing"></form>'},1)
