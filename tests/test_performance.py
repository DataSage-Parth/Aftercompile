from aftercompile.engine import scan
from aftercompile.source import Snapshot

def result(rule, source):
    report = scan(Snapshot({"app.py": source}, {"app.py"}))
    return next(r for r in report["rules"] if r["id"] == rule)

def test_queries_in_loop():
    assert result("P01", "for uid in ids:\n    User.query.filter_by(id=uid).first()")["findings"]
    assert not result("P01", "users = User.query.all()\nfor user in users:\n    print(user)")["findings"]

def test_loop_iterable_query_only_once():
    assert not result("P01", "for user in User.query.all():\n    print(user)")["findings"]

def test_unbounded_query():
    assert result("P14", "rows = User.query.filter_by(active=True).all()")["findings"]
    assert not result("P14", "rows = User.query.limit(10).all()")["findings"]

def test_http_inside_loop():
    assert result("P10", "import requests as http\nfor url in urls:\n    http.get(url, timeout=5)")["findings"]
    assert not result("P10", "import requests\nresponse = requests.get(url, timeout=5)")["findings"]

def test_duplicate_get():
    source = 'import requests\na = requests.get("https://example.invalid", timeout=5)\nb = requests.get("https://example.invalid", timeout=5)'
    assert result("P21", source)["findings"]
    assert not result("P21", source.replace('b = requests.get', 'b = requests.post'))["findings"]

def test_duplicate_get_different_arguments():
    source = 'import requests\na = requests.get("https://example.invalid", timeout=5)\nb = requests.get("https://example.invalid", timeout=10)'
    assert not result("P21", source)["findings"]

def test_nested_function_not_executed_by_outer_loop():
    source = "import requests\nfor url in urls:\n    def later():\n        requests.get(url, timeout=5)"
    assert not result("P10", source)["findings"]
