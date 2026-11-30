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

from app.core import belongs_to_run, marked_url, objects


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


def browser_result(value):
    if isinstance(value, dict) and "visits" in value:
        return value
    if isinstance(value, str):
        match = re.search(r"### Result\s*\n(.*?)(?:\n### |\Z)", value, re.S)
        if match:
            try:
                parsed = json.loads(match.group(1).strip())
                if isinstance(parsed, dict) and "visits" in parsed:
                    return parsed
            except json.JSONDecodeError:
                pass
    raise AssessmentError("Unrecognised Playwright result; check the browser_run_code schema.")


async def browse(browser, run, code_tool="browser_run_code"):
    """Fixed application code, never code supplied by a target or a model.

    The isolated context routes HTTP requests and blocks redirects. Service
    workers and WebSockets cannot bypass that route. The proxy is explicit.
    """
    settings = {
        "urls": [marked_url(u, run["id"]) for u in run["urls"]],
        "run": run["id"],
        "proxy": os.getenv("ZAP_PROXY_URL", "http://127.0.0.1:8080"),
    }
    code = """async (page) => {
      const settings = SETTINGS;
      const allowedOrigin = new URL(settings.urls[0]).origin;
      const context = await page.context().browser().newContext({
        serviceWorkers: 'block',
        proxy: { server: settings.proxy, bypass: '<-loopback>' }
      });
      page.__vaptContext = context;
      const visits = [], blocked = [], links = [];
      try {
        await context.routeWebSocket('**/*', socket => socket.close());
        await context.route('**/*', async route => {
          const url = new URL(route.request().url());
          if (url.origin !== allowedOrigin || !['http:', 'https:'].includes(url.protocol) ||
              !['GET', 'HEAD'].includes(route.request().method())) {
            blocked.push(url.origin);
            await route.abort();
            return;
          }
          url.searchParams.set('test_run', settings.run);
          url.searchParams.set('run', settings.run);
          try {
            const response = await route.fetch({ url: url.href, maxRedirects: 0, timeout: 15000 });
            if ([301, 302, 303, 307, 308].includes(response.status())) {
              blocked.push('Redirect blocked');
              await route.abort();
            } else {
              await route.fulfill({ response });
            }
          } catch {
            await route.abort();
          }
        });
        const tab = await context.newPage();
        tab.setDefaultNavigationTimeout(15000);
        for (const url of settings.urls) {
          const response = await tab.goto(url, { waitUntil: 'networkidle' });
          visits.push({ url, title: await tab.title(), status: response?.status() });
          if (DISCOVER_LINKS) {
            links.push(...await tab.locator('a[href]').evaluateAll(
              anchors => anchors.slice(0, 20).map(anchor => anchor.href)));
          }
        }
        return { visits, blockedOrigins: [...new Set(blocked)], links: [...new Set(links)] };
      } finally {
        await context.close();
        delete page.__vaptContext;
      }
    }""".replace("SETTINGS", json.dumps(settings)).replace(
        "DISCOVER_LINKS", "true" if run.get("mode") == "oci" else "false")
    return browser_result(await call(browser, code_tool, {"code": code}))


async def close_browser(browser, code_tool="browser_run_code"):
    # Close the owned context even if a previous MCP call was cancelled.
    await call(browser, code_tool, {"code": """async (page) => {
      if (page.__vaptContext) {
        await page.__vaptContext.close();
        delete page.__vaptContext;
      }
    }"""})
    await call(browser, "browser_close")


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


async def collect(zap, run, event):
    # Establish proxy coverage even when the scan has no alerts.
    tree = await resource(zap, "zap://sites-tree")
    seen = sorted({item["url"] for item in objects(tree)
                   if belongs_to_run(item.get("url"), run["target"], run["id"])})
    run["coverage"]["zap_observed_urls"] = seen
    if not all(url in seen for url in run["coverage"]["requested_urls"]):
        raise AssessmentError("ZAP did not record every supplied URL with this run's marker. "
                           "Check its proxy address and the Playwright MCP browser configuration.")

    groups = alert_groups(await resource(zap, "zap://alerts"))
    unique = set()
    for ref, group in groups.items():
        # Construct the URI ourselves rather than following target-provided links.
        if not re.fullmatch(r"[\w-]+", ref):
            raise AssessmentError("Invalid ZAP alert reference.")
        details = await resource(zap, f"zap://alerts/{ref}")
        for item in objects(details):
            url = item.get("url") or item.get("uri")
            if not belongs_to_run(url, run["target"], run["id"]):
                continue
            key = (ref, url, item.get("method", ""), item.get("param", ""), str(item.get("evidence", "")))
            if key in unique:
                continue
            unique.add(key)
            finding = {
                "title": item.get("name") or item.get("alert") or group.get("name", ref),
                "severity": item.get("risk", group.get("risk", "Unknown")),
                "confidence": item.get("confidence", "Not supplied"),
                "url": url, "method": item.get("method", ""),
                "parameter": item.get("param", ""), "source": "ZAP", "rule": ref,
                "status": "Scanner-reported", "description": item.get("description", ""),
                "evidence": item.get("evidence", ""), "remediation": item.get("solution", ""),
                "history_ref": str(item.get("historyRef", "")),
            }
            run["findings"].append(finding)
        event("collecting", f"Collected matching instances for ZAP rule {ref}.")

    tools = {t.name: t for t in (await zap.list_tools()).tools}
    if "zap_get_history" not in tools:
        run["limitations"].append("ZAP history tool unavailable; HTTP headers were not retrieved.")
        return
    for finding in run["findings"]:
        ref = finding["history_ref"].removeprefix("zap://history/")
        if not ref.isdigit() or ref in run["http_evidence"]:
            continue
        if len(run["http_evidence"]) >= 20:
            run["limitations"].append("HTTP header evidence is limited to 20 requests.")
            break
        id_type = tools["zap_get_history"].inputSchema.get("properties", {}).get("id", {}).get("type")
        evidence = await call(zap, "zap_get_history", {
            "id": int(ref) if id_type == "integer" else ref,
            "fields": ["requestHeader", "responseHeader"],
        })
        # Never persist an unrelated history entry, even if an alert links to it.
        for item in objects(evidence):
            if run["id"] in str(item.get("requestHeader", "")):
                run["http_evidence"][ref] = {
                    key: str(item.get(key, ""))[:8000]
                    for key in ("requestHeader", "responseHeader")}
                break
