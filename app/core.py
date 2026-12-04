"""Small shared functions: scope checks, redaction, and report rendering."""
import html
import json
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit


def validate_url(url):
    """Validate a target URL; the execution layer additionally enforces scope."""
    parts = urlsplit(url)
    if (parts.scheme not in {"http", "https"} or not parts.hostname
            or parts.username or parts.password or '%' in parts.hostname):
        raise ValueError("Use an HTTP or HTTPS URL without embedded credentials.")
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
    def esc(value):
        return html.escape(str(value))
    api_results = run.get("api_results", [])
    rows = "".join(
        "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in (
            r["case_id"],r["variant"],r["method"],r["url"],r["status"],
            f"{r['duration_ms']} ms","INCONCLUSIVE" if r.get('outcome')=='inconclusive' or r.get('passed') is None else "OBSERVED" if r.get("expectation_source")=="observed" or r.get('outcome')=='observed' else ("PASS" if r["passed"] else "FAIL"))) + "</tr>"
        for r in api_results)
    findings = "".join(
        f"<article><small>{esc(f['severity'])} · {esc(f['status'])} · {esc(f['source'])}</small>"
        f"<h3>{esc(f['title'])}</h3><p>{esc(f['method'])} {esc(f['url'])}</p>"
        f"<p>{esc(f['description'])}</p><h4>Evidence</h4><pre>{esc(f['evidence'])}</pre>"
        f"<h4>Remediation</h4><p>{esc(f['remediation'])}</p></article>"
        for f in run["findings"])
    limitations = "".join(f"<li>{esc(item)}</li>" for item in run["limitations"])
    summary = run.get("ai", {}).get("summary", "")
    summary_section = f"<h2>Agent outcome — advisory</h2><pre>{esc(summary)}</pre>" if summary else ""
    discovery_section = ''
    if run.get('discovery'):
        data = run.get('discovery_data',{})
        operations = ''.join('<tr>'+''.join(f'<td>{esc(value)}</td>' for value in (
            o['method'],o['path'],', '.join(k for k in ('discovered','observed','tested','verified','failed','blocked','unexplored') if o.get(k))))+'</tr>'
            for o in data.get('operations',[]))
        assertions = ''.join(f"<article><h3>{esc(a['id'])}</h3><p>{esc(a.get('source'))} · {esc(a.get('status'))} · "
            f"{esc(a.get('reproducibility','inconclusive'))}</p><pre>{esc(json.dumps(a,indent=2))}</pre></article>"
            for a in data.get('assertions',[]))
        discovery_section = (
            '<h2>Combined discovery coverage</h2><pre>'+esc(json.dumps(run['coverage'].get('summary',{}),indent=2))+'</pre>'
            '<p>'+esc(run['coverage'].get('stop_reason',''))+'</p>'
            '<p>Verified denotes reproduction of a failed executable assertion, not verified application security. '
            'An operation may be both tested and failed; these dimensions are independent.</p>'
            '<table><tr><th>Method</th><th>Operation</th><th>Coverage dimensions</th></tr>'+operations+'</table>'
            '<h2>Assertions, role comparisons and replay verification</h2>'+assertions+
            '<h2>Evidence references</h2><pre>'+esc(json.dumps(run.get('artifacts',[]),indent=2))+'</pre>'
            '<h2>Disposable resource cleanup</h2><pre>'+esc(json.dumps(data.get('resources',[]),indent=2))+'</pre>')
    raw = esc(json.dumps(run, indent=2, ensure_ascii=False))
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Application Assurance</title>"
        "<style>body{font:15px system-ui;color:#312d2a;background:#f7f5f2;max-width:1150px;margin:40px auto;padding:20px}"
        "header{background:#312d2a;color:white;padding:30px;border-top:5px solid #c74634}"
        "h1,h2,h3{font-weight:500}small{color:#c74634}article,pre,.stats{background:white;padding:18px;border:1px solid #e2dbd2}"
        "article{margin:18px 0}table{width:100%;border-collapse:collapse;background:white}td,th{text-align:left;padding:10px;border:1px solid #e2dbd2}"
        "td{overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere}.stats{margin:20px 0}</style></head><body>"
        f"<header><p>APPLICATION ASSURANCE</p><h1>Assessment report</h1><p>{esc(run['target'])}</p></header>"
        f"<div class='stats'><b>{esc(run['status']).upper()}</b> · {len(run['findings'])} scanner finding instances · "
        f"{len(api_results)} API tests · {sum(r.get('passed') is False for r in api_results)} failed API tests<br>"
        f"Assessment: {esc(run['id'])} · Mode: {esc(run['mode'])} · Duration: {esc(run.get('duration_seconds'))} seconds</div>"
        "<p>Scanner observations are not confirmed exploits. Zero findings does not establish that an application is secure.</p>"
        + summary_section + discovery_section + "<h2>API test results</h2><table><tr><th>Test</th><th>Variant</th><th>Method</th><th>URL</th><th>HTTP</th><th>Duration</th><th>Result</th></tr>"
        + rows + "</table><h2>Browser and request diagnostics</h2><p>Supporting observations; action timing does not establish causation.</p><pre>" + esc(json.dumps(run.get('diagnostics',[]),indent=2)) + "</pre><h2>Scanner findings</h2>" + (findings or "<p>No matching scanner findings collected.</p>")
        + "<h2>Coverage and limitations</h2><ul>" + limitations + "</ul>"
        + "<details><summary>Complete structured evidence and activity</summary><pre>" + raw + "</pre></details></body></html>")
