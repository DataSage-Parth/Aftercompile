import pytest
from aftercompile.engine import scan
from aftercompile.source import Snapshot

CASES = [
    ("S08","app.py",'app.config["PERMANENT_SESSION_LIFETIME"] = 4000000','app.config["PERMANENT_SESSION_LIFETIME"] = 3600'),
    ("S10","app.py","import random\ndef reset_token():\n    return random.randint(0, 100)","import secrets\ndef reset_token():\n    return secrets.token_urlsafe(32)"),
    ("S11","app.py",'@app.post("/logout")\ndef logout():\n    return jsonify(ok=True)','@app.post("/logout")\ndef logout():\n    logout_user()\n    return jsonify(ok=True)'),
    ("S40","settings.py","SECURE_SSL_REDIRECT = False","SECURE_SSL_REDIRECT = True"),
    ("S46","app.py","def f():\n    try:\n        work()\n    except Exception as exc:\n        return str(exc), 500",'def f():\n    try:\n        work()\n    except Exception as exc:\n        return "error", 500'),
    ("S47","app.py","Talisman(app, content_security_policy=None)","Talisman(app, content_security_policy=policy)"),
    ("S48","schema.sql","GRANT ALL ON users TO PUBLIC;","GRANT SELECT ON users TO reader;"),
    ("C02","app.py","import math\nx = 1","import math\nx = math.sqrt(4)"),
    ("C03","app.py","def f():\n    x = 1\n    return 2","def f():\n    x = 1\n    return x"),
    ("C24","app.py","def f():\n    return 1\ndef f():\n    return 2","def f():\n    return 1\ndef g():\n    return 2"),
    ("P05","app.py","def f():\n    a = User.query.all()\n    b = User.query.all()","def f():\n    a = User.query.all()\n    b = a"),
    ("P08","app.py","for i in items:\n    sorted(values)","ordered = sorted(values)\nfor i in items:\n    print(ordered)"),
    ("P09","app.py",'import sqlite3\ndef f():\n    conn = sqlite3.connect("db.sqlite")\n    conn.execute("SELECT 1")','import sqlite3\ndef f():\n    conn = sqlite3.connect("db.sqlite")\n    conn.close()'),
    ("P18","index.html","<img alt='a'><img alt='b'><img alt='c'><img alt='d'>","<img alt='a'><img alt='b'><img alt='c'><img alt='d' loading='lazy'>"),
    ("P31","app.py","for item in items:\n    db.session.add(item)","db.session.add_all(items)"),
    ("F16","app.py","for item in items:\n    db.session.commit()","for item in items:\n    db.session.add(item)\ndb.session.commit()"),
    ("U13","index.html","<dialog>Content</dialog>",'<dialog aria-label="Settings">Content</dialog>'),
    ("U15","index.html",'<meta name="robots" content="noindex">','<meta name="robots" content="index">'),
    ("D19","app.py",'@app.get("/debug")\ndef debug():\n    return "ok"','@app.get("/health")\ndef health():\n    return "ok"'),
    ("D20","compose.yml","services:\n  web:\n    mem_limit: 0","services:\n  web:\n    mem_limit: 256m"),
]

def result(rule, path, source):
    report = scan(Snapshot({path:source},{path}))
    return next(r for r in report["rules"] if r["id"] == rule)

@pytest.mark.parametrize("rule,path,bad,good", CASES)
@pytest.mark.parametrize("positive", [True, False])
def test_expanded_signals(rule,path,bad,good,positive):
    assert bool(result(rule,path,bad if positive else good)["findings"]) is positive

def test_package_init_reexport():
    assert not result("C02","pkg/__init__.py","from .api import public_api")["findings"]

def test_intentional_unused_local():
    assert not result("C03","app.py","def f():\n    _unused = 1\n    return 2")["findings"]

def test_debug_route_inventory_not_runtime_proof():
    hit = result("D19","app.py",'@app.get("/debug")\ndef debug():\n    return "ok"')["findings"][0]
    assert hit["confidence"] == "low"
