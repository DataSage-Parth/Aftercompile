from aftercompile.engine import scan
from aftercompile.source import Snapshot

def result(rule, source, path="app.py"):
    report = scan(Snapshot({path: source}, {path}))
    return next(r for r in report["rules"] if r["id"] == rule)

def test_dead_code():
    assert result("C04", "def f():\n    return 1\n    print(2)")["findings"]
    assert not result("C04", "def f():\n    if x:\n        return 1\n    print(2)")["findings"]

def test_global_declarations():
    assert result("C12", "def f():\n    global a,b,c\n    a=1")["findings"]
    assert not result("C12", "def f():\n    return 1")["findings"]

def test_duplicate_function_body():
    body = "\n    a=1\n    b=2\n    c=a+b\n    return c"
    assert result("C01", "def f():"+body+"\ndef g():"+body)["findings"]
    assert not result("C01", "def f():"+body+"\ndef g():\n    return 3")["findings"]

def test_deprecated_import():
    assert result("C19", "from collections import Mapping")["findings"]
    assert not result("C19", "from collections.abc import Mapping")["findings"]

def test_constant_assertion():
    assert result("V15", "def test_f():\n    assert True", "tests/test_demo.py")["findings"]
    assert not result("V15", "def test_f():\n    assert f() == 1", "tests/test_demo.py")["findings"]
