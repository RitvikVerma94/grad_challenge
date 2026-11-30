"""Small shared functions: scope checks, redaction, and report rendering."""
import html
import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


LIMITATIONS = [
    "Deterministic controller; OCI AI is not connected.",
    "Passive ZAP observations are scanner-reported, not verified exploits.",
    "Coverage includes only the supplied pages and their same-origin requests.",
    "No active scanning, crawling, login, or authenticated assessment.",
    "Redirects, WebSockets, and HTTP methods other than GET/HEAD are blocked.",
    "A run marker filters evidence; this is not a separate ZAP session.",
    "Use dedicated local MCP servers; do not share them with other assessments.",
    "Evidence includes selected HTTP headers; bodies and screenshots are not retained.",
]


def validate_url(url):
    """This first version assesses a local lab, matching the existing setup."""
    parts = urlsplit(url)
    if (parts.scheme != "http" or parts.hostname not in
            {"localhost", "127.0.0.1", "::1"} or parts.username or parts.password):
        raise ValueError("Use an HTTP URL on localhost, 127.0.0.1, or [::1].")
    # Accessing port also rejects malformed/out-of-range ports.
    _ = parts.port
    if parts.fragment:
        raise ValueError("Remove the URL fragment (#...).")
    if any(re.search(r"token|password|secret|api.?key|authorization", key, re.I)
           for key, _ in parse_qsl(parts.query)):
        raise ValueError("Do not put credentials in the target URL.")
    return urlunsplit(parts._replace(path=parts.path or "/"))


def origin(url):
    p = urlsplit(url)
    return p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80)


def belongs_to_run(url, target, run_id):
    try:
        return (origin(url) == origin(target) and
                dict(parse_qsl(urlsplit(url).query)).get("test_run") == run_id)
    except (TypeError, ValueError):
        return False


def marked_url(url, run_id):
    p = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
             if k not in {"test_run", "run"}]
    # 'run' is also understood by the existing demo's API button.
    query += [("test_run", run_id), ("run", run_id)]
    return urlunsplit(p._replace(query=urlencode(query)))


def objects(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from objects(child)
    elif isinstance(value, list):
        for child in value:
            yield from objects(child)


def redact(value, secrets=()):
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if re.search(
            r"password|secret|token|authorization|cookie|api.?key", k, re.I)
            else redact(v, secrets)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(item, secrets) for item in value]
    if not isinstance(value, str):
        return value
    for secret in secrets:
        if secret:
            value = value.replace(secret, "[REDACTED]")
    value = re.sub(r"(?im)^((?:authorization|proxy-authorization|cookie|set-cookie)\s*:).*$",
                   r"\1 [REDACTED]", value)
    value = re.sub(r"(?i)([?&](?:[^=&\s]*(?:token|password|secret|api.?key)[^=&\s]*)=)[^&\s]*",
                   r"\1[REDACTED]", value)
    value = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*", r"\1[REDACTED]", value)
    return value


def report_html(run):
    safe = html.escape(json.dumps(run, indent=2, ensure_ascii=False))
    return ("<!doctype html><html><head><meta charset='utf-8'>"
            "<title>VAPT assessment</title><style>"
            "body{font:16px system-ui;max-width:1100px;margin:40px auto;padding:20px}"
            "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f6f8;padding:20px}"
            "</style></head><body><h1>VAPT assessment</h1>"
            f"<p>Status: {html.escape(run['status'])} · "
            f"{len(run['findings'])} scanner-reported finding instances</p>"
            "<p>Zero findings does not establish that an application is secure.</p>"
            f"<pre>{safe}</pre></body></html>")
