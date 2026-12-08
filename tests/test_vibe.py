from aftercompile.engine import scan
from aftercompile.source import Snapshot

def result(rule, text):
    report = scan(Snapshot({"app.py": text}, {"app.py"}))
    return next(r for r in report["rules"] if r["id"] == rule)

def test_exception_false_success():
    text = 'def f():\n    try:\n        save()\n    except Exception:\n        return {"success": True}'
    assert result("F18", text)["findings"]

def test_exception_explicit_error():
    text = 'def f():\n    try:\n        save()\n    except Exception:\n        return {"success": False}, 500'
    assert not result("F18", text)["findings"]

def test_exception_success_with_error_status_not_flagged():
    text = 'def f():\n    try:\n        save()\n    except Exception:\n        return {"success": True}, 500'
    assert not result("F18", text)["findings"]

def test_silent_fallback():
    text = 'def f():\n    try:\n        fetch()\n    except Exception:\n        return []'
    assert result("V18", text)["findings"]
    assert not result("V18", text.replace("return []", "log_error()\n        return []"))["findings"]

def test_specific_exception_not_flagged():
    text = 'def f():\n    try:\n        fetch()\n    except KeyError:\n        return None'
    assert not result("V18", text)["findings"]

def test_fixed_mutation_response():
    text = '@app.post("/api/users")\ndef create():\n    return jsonify(success=True)'
    assert result("V10", text)["findings"]
    assert not result("V10", text.replace("    return", "    save()\n    return"))["findings"]

def test_get_fixed_response_not_flagged():
    text = '@app.get("/api/health")\ndef health():\n    return jsonify(ok=True)'
    assert not result("V10", text)["findings"]

def test_route_methods_list():
    text = '@app.route("/api/users", methods=["POST"])\ndef create():\n    return {"status": "success"}, 201'
    assert result("V10", text)["findings"]

def test_mock_route_return():
    text = '@app.get("/api/users")\ndef users():\n    return jsonify(mock_data)'
    assert result("F17", text)["findings"]
    assert not result("F17", text.replace("mock_data", "users_from_db"))["findings"]

def test_nested_return_not_route_return():
    text = '@app.get("/api/users")\ndef users():\n    def fixture():\n        return mock_data\n    return users_from_db'
    assert not result("F17", text)["findings"]
