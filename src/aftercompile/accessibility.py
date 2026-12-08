"""Bounded HTML accessibility review; no browser execution."""
from html.parser import HTMLParser

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
CONTROL = {"input", "select", "textarea"}
EXEMPT = {"hidden", "submit", "reset", "button", "image"}

class Element:
    def __init__(self, tag, attrs, line, parent):
        self.tag = tag
        self.attrs = dict(attrs)
        self.line = line
        self.parent = parent
        self.children = []
        self.text = []

class Document(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elements = []
        self.stack = []

    def handle_starttag(self, tag, attrs):
        parent = self.stack[-1] if self.stack else None
        item = Element(tag, attrs, self.getpos()[0], parent)
        self.elements.append(item)
        if parent:
            parent.children.append(item)
        if tag not in VOID:
            self.stack.append(item)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for i in range(len(self.stack)-1, -1, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self.stack:
            self.stack[-1].text.append(data)

def dynamic(item):
    return any(any(marker in str(v) for marker in ("{{", "{%", "<%")) or k.startswith((":", "v-", "@")) for k, v in item.attrs.items())

def ancestors(item):
    while item.parent:
        item = item.parent
        yield item

def visible_text(item):
    stack = [item]
    while stack:
        child = stack.pop()
        if child.attrs.get("aria-hidden") == "true":
            continue
        if any(t.strip() for t in child.text):
            return True
        if child.tag == "img" and child.attrs.get("alt"):
            return True
        stack.extend(child.children)
    return False

def named(item, ids):
    attrs = item.attrs
    if (attrs.get("aria-label") or "").strip():
        return True
    references = (attrs.get("aria-labelledby") or "").split()
    if references and all(ref in ids for ref in references):
        return True
    return False

def review_controls(path, doc, ids, evaluated, add):
    labels = {item.attrs.get("for") for item in doc.elements if item.tag == "label" and item.attrs.get("for")}
    for item in doc.elements:
        if item.tag not in CONTROL or dynamic(item):
            continue
        if item.tag == "input" and (item.attrs.get("type") or "text").lower() in EXEMPT:
            continue
        evaluated.add("U05")
        if named(item, ids) or item.attrs.get("id") in labels:
            continue
        if any(parent.tag == "label" for parent in ancestors(item)):
            continue
        add("U05", path, item.line, "medium", "Form control has no recognized associated label or ARIA name.", "Associate a descriptive label or valid accessible name with the control.")

def review_interactive(path, doc, ids, evaluated, add):
    for item in doc.elements:
        if dynamic(item):
            continue
        attrs = item.attrs
        if item.tag == "button" or (item.tag == "a" and attrs.get("href")):
            evaluated.add("U07")
            if not named(item, ids) and not visible_text(item) and not attrs.get("title"):
                add("U07", path, item.line, "medium", "Interactive element has no recognized accessible name.", "Provide visible text or an appropriate accessible name.")
        if attrs.get("tabindex") and attrs["tabindex"].isdigit():
            evaluated.add("U06")
            if int(attrs["tabindex"]) > 0:
                add("U06", path, item.line, "low", "Positive tabindex changes the natural keyboard navigation order.", "Prefer DOM order and tabindex zero when needed.")

def scan_accessibility(path, text, evaluated, add):
    doc = Document()
    doc.feed(text)
    doc.close()
    ids = {item.attrs["id"] for item in doc.elements if item.attrs.get("id")}
    review_controls(path, doc, ids, evaluated, add)
    review_interactive(path, doc, ids, evaluated, add)
