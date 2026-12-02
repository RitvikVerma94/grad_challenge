"""MCP transport and the two tools used by the assessment worker."""
import asyncio
import json
import os
import re
from contextlib import asynccontextmanager
from datetime import timedelta

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from app.core import objects, redact
from app.contracts import canonical_origin


class AssessmentError(Exception):
    """A message written by this application and safe to show in the UI."""


def decode(result):
    structured = getattr(result, "structuredContent", None)
    if structured is not None:
        return structured
    blocks = getattr(result, "contents", None)
    if blocks is None:
        blocks = getattr(result, "content", [])
    text = "\n".join(b.text for b in blocks if getattr(b, "text", None) is not None)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


@asynccontextmanager
async def connect(endpoint, key=""):
    headers = {"Authorization": key} if key else {}
    async with httpx.AsyncClient(headers=headers, timeout=60, trust_env=False) as client:
        async with streamable_http_client(endpoint, http_client=client) as (read, write, _):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=60)) as session:
                await session.initialize()
                yield session


async def call(session, name, arguments=None):
    result = await session.call_tool(name, arguments=arguments or {})
    if result.isError:
        # Tool output can include credentials or unrelated target data.
        raise AssessmentError(f"{name} failed. Check the local MCP server terminal.")
    return decode(result)


async def resource(session, uri):
    value = decode(await session.read_resource(uri))
    if isinstance(value, str):
        raise AssessmentError("ZAP returned text instead of the expected JSON resource.")
    return value


def pending_count(value):
    if isinstance(value, (int, str)) and str(value).strip().isdigit():
        return int(value)
    if isinstance(value, str):
        # ZAP MCP 0.4 returns a human-readable status, rather than JSON.
        match = re.search(r"^\s*Records to scan:\s*(\d+)\s*$", value, re.MULTILINE)
        if match:
            return int(match.group(1))
    for item in objects(value):
        for key in ("recordsToScan", "records_to_scan", "remaining", "count", "records"):
            count = item.get(key)
            if isinstance(count, (int, str)) and str(count).isdigit():
                return int(count)
    raise AssessmentError("Unrecognised ZAP passive queue status.")


async def wait_passive(zap, event):
    async with asyncio.timeout(90):
        empty = 0
        previous = None
        while empty < 3:
            count = pending_count(await call(zap, "zap_get_passive_scan_status"))
            if count != previous:
                event("analysing", f"ZAP passive queue: {count} HTTP records remaining.")
            previous = count
            empty = empty + 1 if count == 0 else 0
            await asyncio.sleep(1)


def alert_groups(summary):
    groups = {str(item["alertRef"]): item for item in objects(summary) if item.get("alertRef")}
    empty = summary == [] or (isinstance(summary, dict) and summary.get("alerts") == [])
    if not groups and not empty:
        # A schema error must never look like a clean scan.
        raise AssessmentError("ZAP alert summary schema was not recognised.")
    return groups


async def history_last_id(zap):
    summary = await resource(zap, "zap://history")
    count = summary.get("count") if isinstance(summary, dict) else None
    if type(count) is not int or count < 0:
        raise AssessmentError("ZAP history summary was not recognised.")
    # MCP 0.4's 'count' is ExtensionHistory.getLastHistoryId().
    return count


def history_request(headers):
    """Parse only request metadata; never treat target text as instructions."""
    from urllib.parse import urljoin
    lines = headers.splitlines()
    if not lines or len(lines[0].split()) < 2:
        return None
    method, path = lines[0].split()[:2]
    fields = {line.partition(":")[0].lower(): line.partition(":")[2].strip()
              for line in lines[1:] if ":" in line}
    return method, path, fields


def request_key(method, url):
    from urllib.parse import parse_qsl, unquote, urlsplit
    p = urlsplit(url)
    return method, canonical_origin(url), unquote(p.path or "/"), tuple(sorted(parse_qsl(p.query, keep_blank_values=True)))


async def collect(zap, run, event, secrets=()):
    """Correlate using a header and history IDs; don't add query parameters."""
    from urllib.parse import urlsplit
    tools = {t.name: t for t in (await zap.list_tools()).tools}
    if "zap_get_history" not in tools:
        raise AssessmentError("This workflow requires the ZAP MCP history tool.")
    start = run["coverage"]["history_start"]
    end = await history_last_id(zap)
    if end < start or end-start > 200:
        raise AssessmentError("ZAP history changed unexpectedly or exceeds the 200-entry correlation limit. Use a dedicated session.")
    id_type = tools["zap_get_history"].inputSchema.get("properties", {}).get("id", {}).get("type")
    matched = {}
    for ident in range(start+1, end+1):
        result = await zap.call_tool("zap_get_history", arguments={
            "id": ident if id_type == "integer" else str(ident),
            "fields": ["requestHeader", "responseHeader"]})
        if result.isError:
            continue  # History IDs can have gaps.
        for item in objects(decode(result)):
            parsed = history_request(str(item.get("requestHeader", "")))
            if parsed is None:
                continue
            method, path, headers = parsed
            if headers.get("x-vapt-assessment") != run["id"]:
                continue
            for allowed in run["allowed_origins"]:
                # ZAP can store an origin-form path or an absolute request URI.
                url = path if path.startswith(("http://", "https://")) else allowed+path
                try:
                    if canonical_origin(url) != allowed or headers.get("host", "").lower() != urlsplit(allowed).netloc.lower():
                        continue
                    # Confirm the scheme using actual engine observations as well.
                    if request_key(method,url) not in {request_key(r["method"],r["url"]) for r in run["coverage"]["requests"]}:
                        continue
                except ValueError:
                    continue
                matched[str(ident)] = {"url": url, "method": method,
                                       "requestHeader": str(item.get("requestHeader", ""))[:8000],
                                       "responseHeader": str(item.get("responseHeader", ""))[:8000]}
                break
    expected = {request_key(r["method"],r["url"]) for r in run["coverage"]["requests"]}
    seen = {request_key(r["method"],r["url"]) for r in matched.values()}
    run["coverage"]["zap_observed_urls"] = sorted({r["url"] for r in matched.values()})
    run["coverage"]["history_end"] = end
    if not expected or not expected.issubset(seen):
        raise AssessmentError("ZAP did not record all assessed requests. Check proxy configuration and use a dedicated ZAP session.")

    run["http_evidence"] = {ref: redact(value,secrets) for ref,value in list(matched.items())[:20]}
    findings = {}
    for ref, group in alert_groups(await resource(zap, "zap://alerts")).items():
        if not re.fullmatch(r"[\w-]+", ref):
            raise AssessmentError("Invalid ZAP alert reference.")
        for item in objects(await resource(zap, f"zap://alerts/{ref}")):
            history = str(item.get("historyRef", "")).removeprefix("zap://history/")
            if history not in matched:
                continue
            request = matched[history]
            finding = {"title": item.get("name") or item.get("alert") or group.get("name",ref),
                       "severity": item.get("risk",group.get("risk","Unknown")),
                       "confidence": item.get("confidence","Not supplied"),
                       "url": request["url"], "method": request["method"],
                       "parameter": item.get("param",""), "source": "ZAP", "rule": ref,
                       "status": "Scanner-reported", "description": item.get("description",""),
                       "evidence": item.get("evidence",""), "remediation": item.get("solution",""),
                       "history_ref": history}
            findings[(ref,history,str(item.get("param","")),str(item.get("evidence","")))] = redact(finding,secrets)
    run["findings"] = list(findings.values())
    event("zap",f"Correlated {len(matched)} HTTP records and collected {len(findings)} scanner finding instances.")
    return {"finding_count":len(findings), "findings":[{k:f[k] for k in ("title","severity","url","rule")} for f in run["findings"][:30]]}
