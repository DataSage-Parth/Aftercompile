from aftercompile.engine import scan
from aftercompile.source import Snapshot

def result(rule, files):
    report = scan(Snapshot(files, set(files)))
    return next(r for r in report["rules"] if r["id"] == rule)

def test_unlabeled_control():
    assert result("U05", {"index.html": '<input id="email" placeholder="Email">'})["findings"]
    assert not result("U05", {"index.html": '<label for="email">Email</label><input id="email">'})["findings"]

def test_nested_label_and_aria_name():
    html = '<label>Name<input></label><input aria-label="Email"><input type="hidden">'
    assert not result("U05", {"index.html": html})["findings"]

def test_empty_button():
    assert result("U07", {"index.html": "<button></button>"})["findings"]
    assert not result("U07", {"index.html": '<button aria-label="Save"></button>'})["findings"]

def test_positive_tabindex():
    assert result("U06", {"index.html": '<button tabindex="3">Save</button>'})["findings"]
    assert not result("U06", {"index.html": '<button tabindex="0">Save</button>'})["findings"]

def test_explicit_root_user():
    assert result("D17", {"Dockerfile": "FROM python:3.12\nUSER root\n"})["findings"]
    assert not result("D17", {"Dockerfile": "FROM python:3.12\nUSER 1000\n"})["findings"]

def test_multistage_dockerfile():
    assert not result("D17", {"Dockerfile": "FROM python:3.12 AS build\nUSER root\nFROM python:3.12\nUSER 1000"})["findings"]

def test_public_sensitive_files():
    assert result("S45", {"public/.env": "X=1"})["findings"]
    assert not result("S45", {"private/.env": "X=1"})["findings"]

def test_dynamic_control_not_claimed_unlabeled():
    assert not result("U05", {"index.html": '<input :aria-label="name">'})["findings"]
