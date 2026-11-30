"""Application tests with synthetic MCP responses; these are not live scans."""
import asyncio
import json
import tempfile
import time
import unittest
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from app import api, storage
from app.core import belongs_to_run, marked_url, redact, report_html, validate_url
from app.controller import candidate_urls, validate_choice
from app.mcp_tools import alert_groups, pending_count
from app.oci_ai import validate_explanations


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_sdk_transport_initializes_with_custom_http_client(self):
        import httpx
        from app import mcp_tools

        real_client = httpx.AsyncClient
        methods = []

        async def respond(request):
            self.assertEqual(request.headers.get("Authorization"), "synthetic-key")
            if request.method != "POST":
                return httpx.Response(405)
            message = json.loads(request.content)
            methods.append(message["method"])
            if "id" not in message:
                return httpx.Response(202)
            if message["method"] == "initialize":
                result = {"protocolVersion": message["params"]["protocolVersion"],
                          "capabilities": {"tools": {}},
                          "serverInfo": {"name": "synthetic-server", "version": "1"}}
            else:
                result = {"tools": []}
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})

        def client(**kwargs):
            return real_client(transport=httpx.MockTransport(respond), **kwargs)

        with patch.object(mcp_tools.httpx, "AsyncClient", client):
            async with mcp_tools.connect("http://127.0.0.1:9999/mcp", "synthetic-key") as session:
                self.assertEqual((await session.list_tools()).tools, [])
        self.assertIn("initialize", methods)
        self.assertIn("tools/list", methods)


class FakeMCP:
    def __init__(self, test):
        self.test = test

    async def list_tools(self):
        return SimpleNamespace(tools=[SimpleNamespace(name=n, inputSchema={})
                                     for n in (self.test.code_tool, "zap_get_history")])

    async def call_tool(self, name, arguments):
        run = storage.get(api.app.state.active_id)
        if name in ("browser_run_code", "browser_run_code_unsafe") and "const settings" in arguments["code"]:
            self.test.browsing = True
            if self.test.hang:
                await asyncio.sleep(60)
            if self.test.tool_fails:
                return SimpleNamespace(isError=True, structuredContent=None, content=[])
            settings, _ = json.JSONDecoder().raw_decode(arguments["code"].split("const settings = ", 1)[1])
            value = {"visits": [{"url": url, "status": 200} for url in settings["urls"]],
                     "blockedOrigins": []}
            # Exercise the text format actually used by Playwright MCP.
            return SimpleNamespace(isError=False, structuredContent=None, content=[
                SimpleNamespace(text="### Result\n" + json.dumps(value) + "\n### Ran Playwright code\n...")])
        if name == "browser_close":
            self.test.closed = True
        value = {
            "zap_version": {"version": "synthetic-test"},
            "zap_get_passive_scan_status": "Passive scan: idle\nRecords to scan: 0",
            "zap_get_history": {
                "requestHeader": f"GET /?test_run={run['id']} HTTP/1.1\r\nAuthorization: Bearer test-secret\r\nCookie: session=private",
                "responseHeader": "HTTP/1.1 200 OK\r\nSet-Cookie: session=private",
            },
        }.get(name, {})
        return SimpleNamespace(isError=False, structuredContent=value)

    async def read_resource(self, uri):
        run = storage.get(api.app.state.active_id)
        url = run["coverage"]["requested_urls"][0]
        if uri == "zap://sites-tree":
            value = [{"url": u} for u in run["coverage"]["requested_urls"]] if self.test.traffic else []
        elif uri == "zap://alerts":
            value = [] if self.test.clean else [{"alertRef": "100-1", "name": "<script>alert(1)</script>", "risk": "Medium"}]
        else:
            value = [
                {"url": url, "evidence": "test-secret", "solution": "Add a header", "historyRef": "123"},
                {"url": marked_url(run["target"], "foreign-run"), "evidence": "unrelated-evidence"},
                {"url": "http://localhost:9999/?test_run=" + run["id"], "evidence": "foreign-origin"},
            ]
        return SimpleNamespace(contents=[SimpleNamespace(text=json.dumps(value))])


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.data_patch = patch.object(storage, "DATA", Path(self.temp.name))
        self.data_patch.start()
        self.clean = self.hang = self.tool_fails = self.closed = self.browsing = False
        self.traffic = True
        self.code_tool = "browser_run_code"

        @asynccontextmanager
        async def connection(*args):
            yield FakeMCP(self)

        self.mcp_patch = patch("app.worker.connect", connection)
        self.mcp_patch.start()
        self.client = TestClient(api.app)
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.mcp_patch.stop()
        self.data_patch.stop()
        self.temp.cleanup()

    def start(self, **changes):
        body = {"request_id": str(uuid4()), "target": "http://127.0.0.1:8765/",
                "api_url": "", "authorized": True, "zap_key": "test-secret"}
        body.update(changes)
        response = self.client.post("/assessments", json=body)
        self.assertEqual(response.status_code, 202, response.text)
        return response.json()["id"], body

    def finished(self, run_id):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            run = self.client.get(f"/assessments/{run_id}").json()
            if run["finished_at"] and (storage.DATA / run_id / "report.html").exists():
                return run
            time.sleep(.03)
        self.fail("Assessment did not finish")

    def test_findings_are_scoped_redacted_and_exported(self):
        first, body = self.start()
        run = self.finished(first)
        self.assertEqual(run["status"], "completed")
        self.assertEqual(len(run["findings"]), 1)
        encoded = json.dumps(run)
        for forbidden in ("test-secret", "unrelated-evidence", "foreign-origin", "session=private"):
            self.assertNotIn(forbidden, encoded)
        report = self.client.get(f"/assessments/{first}/report").text
        self.assertNotIn("<script>", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertEqual(self.client.post("/assessments", json=body).json()["id"], first)
        second, _ = self.start()
        second_run = self.finished(second)
        self.assertNotIn(first, json.dumps(second_run))
        self.assertTrue(self.closed)

    def test_no_alerts_is_valid_with_proxy_evidence(self):
        self.clean = True
        run = self.finished(self.start()[0])
        self.assertEqual(run["status"], "completed")
        self.assertEqual(run["findings"], [])
        self.assertTrue(run["coverage"]["zap_observed_urls"])

    def test_renamed_playwright_code_tool_is_supported(self):
        self.code_tool = "browser_run_code_unsafe"
        run = self.finished(self.start()[0])
        self.assertEqual(run["status"], "completed")
        self.assertIn("browser_run_code_unsafe", run["tools"]["Playwright MCP"])

    def test_oci_controller_selects_extra_visit_and_preserves_findings(self):
        class Planner:
            settings = {"model_id": "synthetic-model"}
            calls = 0

            def __init__(self, key):
                pass

            async def choose(self, visits, candidates, remaining):
                self.calls += 1
                return {"action": "visit", "candidate": 0, "reason": "Examine the supplied API response."}

            async def explain(self, findings):
                self.calls += 1
                return [{"finding_index": 0, "explanation": "A header may be missing.",
                         "next_step": "Review the server header configuration."}]

            def close(self):
                pass

        with patch("app.worker.OciPlanner", Planner):
            run = self.finished(self.start(mode="oci", cloud_consent=True,
                                          api_url="http://127.0.0.1:8765/api/items")[0])
        self.assertEqual(run["status"], "completed")
        self.assertEqual(len(run["coverage"]["visits"]), 2)
        self.assertEqual(run["ai"]["calls"], 2)
        self.assertEqual(run["ai"]["decisions"][0]["url"], "http://127.0.0.1:8765/api/items")
        self.assertEqual(run["findings"][0]["status"], "Scanner-reported")
        self.assertEqual(len(run["ai"]["explanations"]), 1)

    def test_oci_requires_cloud_consent(self):
        _, body = self.start_payload()
        body["mode"] = "oci"
        response = self.client.post("/assessments", json=body)
        self.assertEqual(response.status_code, 400)
        self.assertFalse(self.browsing)

    def test_dashboard_displays_completed_run_and_reports(self):
        from streamlit.testing.v1 import AppTest
        run_id, _ = self.start()
        self.finished(run_id)

        @contextmanager
        def api_client(**kwargs):
            yield SimpleNamespace(request=self.client.request)

        with patch("httpx.Client", api_client):
            screen = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "ui.py"))
            screen.session_state["run_id"] = run_id
            screen.run(timeout=20)
        self.assertEqual(list(screen.exception), [])
        self.assertEqual(screen.metric[0].value, "completed")
        self.assertEqual(len(screen.get("download_button")), 2)

    def test_missing_proxy_traffic_is_failure(self):
        self.clean = True
        self.traffic = False
        run = self.finished(self.start()[0])
        self.assertEqual(run["status"], "failed")
        self.assertIn("did not record", json.dumps(run["events"]))

    def test_cancel_reaches_browser_and_preserves_report(self):
        self.hang = True
        run_id, _ = self.start()
        deadline = time.monotonic() + 3
        while not self.browsing and time.monotonic() < deadline:
            time.sleep(.01)
        _, body = self.start_payload()
        self.assertEqual(self.client.post("/assessments", json=body).status_code, 409)
        self.client.post(f"/assessments/{run_id}/cancel")
        run = self.finished(run_id)
        self.assertEqual(run["status"], "cancelled")
        self.assertTrue(self.closed)

    def start_payload(self):
        run_id = str(uuid4())
        return run_id, {"request_id": run_id, "target": "http://127.0.0.1:8765/", "authorized": True}

    def test_tool_error_is_not_clean_completion(self):
        self.tool_fails = True
        run = self.finished(self.start()[0])
        self.assertEqual(run["status"], "failed")
        self.assertTrue(self.closed)

    def test_timeout_keeps_partial_coverage(self):
        async def timeout(*args):
            raise TimeoutError()
        with patch("app.worker.wait_passive", timeout):
            run = self.finished(self.start()[0])
        self.assertEqual(run["status"], "timed_out")
        self.assertTrue(run["coverage"]["visits"])
        self.assertTrue(self.closed)

    def test_scope_and_authorization_rejected(self):
        for changes in ({"target": "https://example.com/"},
                        {"api_url": "http://127.0.0.1:9999/"},
                        {"target": "http://user:pass@localhost/"}):
            _, body = self.start_payload()
            body.update(changes)
            self.assertEqual(self.client.post("/assessments", json=body).status_code, 400)
        _, body = self.start_payload()
        body["authorized"] = False
        self.assertEqual(self.client.post("/assessments", json=body).status_code, 422)


class ParserTests(unittest.TestCase):
    def test_model_cannot_invent_urls_or_tool_actions(self):
        candidates = candidate_urls([
            "http://127.0.0.1:8765/api/items", "http://127.0.0.1:9999/",
            "http://evil.example/", "http://127.0.0.1:8765/?token=secret"],
            "http://127.0.0.1:8765/", ["http://127.0.0.1:8765/"])
        self.assertEqual(candidates, ["http://127.0.0.1:8765/api/items"])
        for choice in [
            {"action": "shell", "reason": "Run a command"},
            {"action": "visit", "candidate": 9, "reason": "Go elsewhere"},
            {"action": "visit", "candidate": True, "reason": "Invalid index type"},
            {"action": "finish", "url": "http://evil.example/", "reason": "Extra field"},
        ]:
            with self.assertRaises(Exception):
                validate_choice(choice, candidates)

    def test_model_explanations_cannot_reference_unknown_findings(self):
        good = {"finding_index": 0, "explanation": "Possible impact", "next_step": "Review configuration"}
        self.assertEqual(validate_explanations({"explanations": [good]}, 1), [good])
        for items in ([{**good, "finding_index": 1}], [{**good, "status": "Verified"}], []):
            with self.assertRaises(Exception):
                validate_explanations({"explanations": items}, 1)

    def test_installed_zap_passive_status_text(self):
        self.assertEqual(pending_count("Passive scan: idle\nRecords to scan: 0"), 0)
        self.assertEqual(pending_count("Passive scan: running\r\nRecords to scan: 12"), 12)
        self.assertEqual(pending_count({"recordsToScan": "3"}), 3)
        with self.assertRaises(Exception):
            pending_count("Passive scan: unavailable")

    def test_unknown_scanner_schema_is_rejected(self):
        with self.assertRaises(Exception):
            alert_groups({"unexpected": "schema"})
        with self.assertRaises(Exception):
            pending_count({"unexpected": 0})

    def test_scope_marker_and_secret_redaction(self):
        target = validate_url("http://127.0.0.1:8765/")
        self.assertTrue(belongs_to_run(marked_url(target, "abc"), target, "abc"))
        self.assertFalse(belongs_to_run(marked_url(target, "other"), target, "abc"))
        self.assertNotIn("abc123", redact("GET /?access_token=abc123 HTTP/1.1"))


if __name__ == "__main__":
    unittest.main()
