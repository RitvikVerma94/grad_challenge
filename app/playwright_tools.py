"""Browser lifecycle, scope validation and screenshot evidence for discovery."""
import asyncio
import ipaddress
import os
import socket
from urllib.parse import urldefrag
from referencing.exceptions import NoSuchResource
from playwright.async_api import async_playwright
from app import storage
from app.contracts import canonical_origin
from app.core import redact, validate_url
from app.mcp_tools import AssessmentError


def deny_remote_schema(uri):
    raise NoSuchResource(ref=uri)


class PlaywrightTools:
    def __init__(self, run, headers, secrets, event):
        self.run, self.secrets, self.event = run, secrets, event
        self.api_only = run.get('assessment_type', 'combined') == 'api'
        self.auth_origin = canonical_origin(run["api_cases"][0]["url"] if run["api_cases"] else run["target"])
        self.pw = self.browser = self.context = self.page = None
        self.paused = False
        self.proxy = {"server": os.getenv("ZAP_PROXY_URL", "http://127.0.0.1:8080"), "bypass": "<-loopback>"}

    async def check_url(self, url):
        try:
            url = validate_url(urldefrag(url)[0])
            if canonical_origin(url) not in self.run["allowed_origins"]:
                raise ValueError("URL is outside the declared origins")
            from urllib.parse import urlsplit
            host = urlsplit(url).hostname
            addresses = await asyncio.wait_for(asyncio.to_thread(socket.getaddrinfo, host, None), timeout=5)
            if not addresses:
                raise ValueError("DNS returned no addresses")
            for item in addresses:
                address = ipaddress.ip_address(item[4][0].split('%')[0])
                if address.is_link_local or address.is_multicast or address.is_unspecified:
                    raise ValueError("Link-local, multicast and unspecified addresses are excluded")
            return url
        except (ValueError, OSError, TimeoutError):
            raise AssessmentError("Request blocked: URL is outside scope, cannot resolve, or uses an excluded address.") from None

    async def start(self):
        # Finish acquiring the driver even if the deadline arrives during startup,
        # so the worker's finally block has a handle it can close.
        startup = asyncio.create_task(async_playwright().start())
        try:
            self.pw = await asyncio.shield(startup)
        except asyncio.CancelledError:
            self.pw = await startup
            raise
        if self.api_only:
            self.context = await self.pw.request.new_context(proxy=self.proxy, timeout=15000)
            self.run['tools']['Playwright'] = 'Direct Python APIRequestContext (no browser)'
            return
        self.browser = await self.pw.chromium.launch(
            channel=os.getenv("PLAYWRIGHT_CHANNEL", "chrome"),
            headless=not self.run["headed"], args=["--proxy-bypass-list=<-loopback>"])
        self.context = await self.browser.new_context(proxy=self.proxy, service_workers="block", accept_downloads=False)
        await self.context.route_web_socket("**/*", lambda ws: ws.close())
        await self.context.route("**/*", self.route)
        self.page = await self.context.new_page()
        self.page.set_default_timeout(15000)
        self.page.on("dialog", lambda dialog: dialog.dismiss())
        self.run["tools"]["Playwright"] = "Direct Python browser + APIRequestContext"

    def record_request(self, url, method, status):
        item = {"url": url, "method": method, "status": status}
        self.run["coverage"]["requests"].append(redact(item, self.secrets))
        self.event("traffic", f"{method} {redact(url, self.secrets)} → {status}")

    async def screenshot(self):
        if not self.run["screenshots"] or self.page is None:
            raise AssessmentError("Screenshot retention is not enabled for this assessment.")
        folder = storage.DATA / self.run["id"] / "evidence"
        folder.mkdir(parents=True, exist_ok=True)
        name = f"page-{len(self.run['artifacts'])+1}.png"
        await self.page.screenshot(path=str(folder/name), full_page=True)
        self.run["artifacts"].append({"name": name, "kind": "screenshot", "url": redact(self.page.url, self.secrets)})
        self.event("evidence", f"Saved screenshot {name}; images are retained locally and are not sent to OCI.")
        return {"evidence": name}

    async def close(self):
        errors = []
        for resource, method in [(self.context,"dispose" if self.api_only else "close"),(self.browser,"close"),(self.pw,"stop")]:
            if resource is not None:
                try:
                    await getattr(resource,method)()
                except Exception:
                    errors.append(method)
        if errors:
            raise AssessmentError("Playwright cleanup failed; restart the backend before another assessment.")
