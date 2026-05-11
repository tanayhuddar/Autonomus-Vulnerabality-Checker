import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def _set_param(url, name, value):
    parts = urlsplit(url)
    items = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    kept = [(k, v) for k, v in items if k != name]
    kept.append((name, value))
    query = urlencode(kept, doseq=True)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def _dup_param(url, name, v1, v2):
    parts = urlsplit(url)
    items = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    items.append((name, v1))
    items.append((name, v2))
    query = urlencode(items, doseq=True)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def _ensure_param(url):
    parts = urlsplit(url)
    if parts.query:
        return url
    token = secrets.token_hex(4)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "nexscan=" + token, ""))


def _append_path_marker(url, marker):
    parts = urlsplit(url)
    path = parts.path or "/"
    if not path.endswith("/"):
        path = path + "/"
    path = path + marker
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def build(token, enable_post=False):
    safe_token = "nexscan_" + token

    def sqli(u):
        return _set_param(_ensure_param(u), "q", safe_token)

    def xss(u):
        return _set_param(_ensure_param(u), "q", safe_token)

    def traversal(u):
        return _set_param(_ensure_param(u), "path", safe_token)

    def lfi(u):
        return _set_param(_ensure_param(u), "file", safe_token)

    def redirect(u):
        return _set_param(_ensure_param(u), "next", "https://example.com/")

    def hpp(u):
        return _dup_param(_ensure_param(u), "id", safe_token, safe_token + "2")

    def ssti(u):
        return _set_param(_ensure_param(u), "template", safe_token)

    def jsonp(u):
        return _set_param(_ensure_param(u), "callback", safe_token)

    def auth(u):
        return _set_param(_ensure_param(u), "role", safe_token)

    def info(u):
        return _set_param(_ensure_param(u), "debug", safe_token)

    def header_marker(u):
        return {"url": u, "method": "GET", "headers": {"X-NexScan": safe_token}}

    def path_marker(u):
        return _append_path_marker(u, safe_token)

    def post_marker(u):
        return {"url": u, "method": "POST", "data": {"nexscan": safe_token}}

    out = [
        {"id": "sqli", "type": "SQLi", "payload": safe_token, "apply": sqli},
        {"id": "xss", "type": "XSS", "payload": safe_token, "apply": xss},
        {"id": "traversal", "type": "Traversal", "payload": safe_token, "apply": traversal},
        {"id": "lfi", "type": "LFI", "payload": safe_token, "apply": lfi},
        {"id": "redirect", "type": "OpenRedirect", "payload": "https://example.com/", "apply": redirect},
        {"id": "hpp", "type": "HPP", "payload": "id=" + safe_token + "&id=" + safe_token + "2", "apply": hpp},
        {"id": "ssti", "type": "SSTI", "payload": safe_token, "apply": ssti},
        {"id": "jsonp", "type": "JSONP", "payload": safe_token, "apply": jsonp},
        {"id": "auth", "type": "Auth", "payload": "role=" + safe_token, "apply": auth},
        {"id": "info", "type": "InfoLeak", "payload": "debug=" + safe_token, "apply": info},
        {"id": "header_marker", "type": "HeaderMarker", "payload": "X-NexScan: " + safe_token, "apply": header_marker},
        {"id": "path_marker", "type": "PathMarker", "payload": "/" + safe_token, "apply": path_marker},
    ]

    if enable_post:
        out.append({"id": "post_marker", "type": "PostMarker", "payload": "POST nexscan=" + safe_token, "apply": post_marker})

    return out
