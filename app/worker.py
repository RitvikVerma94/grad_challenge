"""One background task, independent of Streamlit reruns."""
import asyncio
import os
import time
from contextlib import AsyncExitStack

from app import storage
from app.controller import candidate_urls, next_action, validate_action, validate_choice
from app.core import marked_url, redact
from app.mcp_tools import AssessmentError, browse, call, close_browser, collect, connect, wait_passive
from app.oci_ai import OciPlanner


def safe_error(exc):
    if isinstance(exc, AssessmentError):
        return str(exc)
    for child in getattr(exc, "exceptions", []):
        message = safe_error(child)
        if message:
            return message
    return None


async def execute(run, key):
    started = time.monotonic()
    browser = None
    code_tool = "browser_run_code"
    planner = None

    def persist():
        storage.save(redact(run, [key]))

    def event(phase, message):
        run["phase"] = phase
        run["events"].append({"time": storage.now(), "phase": phase, "message": message})
        persist()

    run["status"] = "running"
    event("connecting", "Connecting to Playwright MCP and ZAP MCP.")
    try:
        async with asyncio.timeout(240):
            if run["mode"] == "oci":
                event("oci_setup", "Loading the local OCI profile. Credentials stay on this machine.")
                planner = OciPlanner(key)
                run["ai"]["model_id"] = planner.settings["model_id"]
            async with AsyncExitStack() as stack:
                zap = await stack.enter_async_context(connect(
                    os.getenv("ZAP_MCP_URL", "http://127.0.0.1:8282"), key))
                browser = await stack.enter_async_context(connect(
                    os.getenv("PLAYWRIGHT_MCP_URL", "http://127.0.0.1:8931/mcp")))
                run["cleanup"] = "Browser cleanup pending"
                try:
                    run["tools"]["ZAP"] = await call(zap, "zap_version")
                    names = {t.name for t in (await browser.list_tools()).tools}
                    code_tool = next((name for name in ("browser_run_code", "browser_run_code_unsafe")
                                      if name in names), None)
                    if code_tool is None:
                        raise AssessmentError("Playwright MCP must expose a Playwright code tool for scoped browsing.")
                    run["tools"]["Playwright MCP"] = f"Connected; {code_tool} available"
                    completed = []
                    while (action := next_action(completed)) is not None:
                        validate_action(action, completed)
                        event(action.name, action.reason)
                        if action.name == "browse":
                            result = await browse(browser, run, code_tool)
                            run["coverage"]["visits"] = result["visits"]
                            run["coverage"]["blocked_origins"] = result.get("blockedOrigins", [])
                            if planner is not None:
                                visited = list(run["urls"])
                                discovered = [run["api_url"]] + result.get("links", [])
                                for remaining in (2, 1):
                                    candidates = candidate_urls(discovered, run["target"], visited)
                                    if not candidates:
                                        event("ai_planning", "No unvisited, permitted candidates remain.")
                                        break
                                    event("ai_planning", "Asking OCI to choose the next candidate or finish browsing.")
                                    choice = await planner.choose(run["coverage"]["visits"], candidates, remaining)
                                    url = validate_choice(choice, candidates)
                                    run["ai"]["decisions"].append({
                                        "action": choice["action"], "url": url, "reason": choice["reason"]})
                                    event("ai_decision", choice["reason"])
                                    if url is None:
                                        break
                                    visited.append(url)
                                    run["urls"].append(url)
                                    run["coverage"]["requested_urls"].append(marked_url(url, run["id"]))
                                    persist()
                                    observation = await browse(browser, {**run, "urls": [url]}, code_tool)
                                    run["coverage"]["visits"].extend(observation["visits"])
                                    run["coverage"]["blocked_origins"].extend(observation.get("blockedOrigins", []))
                                    discovered.extend(observation.get("links", []))
                                    persist()
                                else:
                                    event("ai_planning", "The two-visit exploration limit was reached.")
                        elif action.name == "wait_passive":
                            await wait_passive(zap, event)
                        elif action.name == "collect":
                            await collect(zap, run, event)
                        completed.append(action.name)
                        persist()
                    if planner is not None:
                        event("ai_review", "Asking OCI to explain the collected scanner findings.")
                        run["ai"]["explanations"] = await planner.explain(redact(run["findings"], [key]))
                        event("ai_review", "OCI explanations validated and linked to scanner findings.")
                    run["status"] = "completed"
                finally:
                    if browser is not None:
                        cleanup = asyncio.create_task(asyncio.wait_for(close_browser(browser, code_tool), timeout=15))
                        try:
                            try:
                                await asyncio.shield(cleanup)
                            except asyncio.CancelledError:
                                # Keep the MCP session alive until actual browser cleanup ends.
                                await cleanup
                                run["cleanup"] = "Browser context and MCP browser closed"
                                raise
                            run["cleanup"] = "Browser context and MCP browser closed"
                        except Exception:
                            run["cleanup"] = "Cleanup failed; restart both MCP servers before another run"
                            if run["status"] == "completed":
                                run["status"] = "failed"
                            event("cleanup", run["cleanup"])
    except asyncio.CancelledError:
        run["status"] = "cancelled"
        event("cancelled", "Assessment stopped. Partial coverage and findings are retained.")
    except TimeoutError:
        run["status"] = "timed_out"
        event("timed_out", "The assessment or one of its phases exceeded its time limit.")
    except Exception as exc:
        run["status"] = "failed"
        # Our validation messages are useful; transport/server outputs can contain secrets.
        message = safe_error(exc) or (
            f"MCP connection or execution failed ({type(exc).__name__}). "
            "Check that both servers are running and the ZAP MCP key is correct.")
        event("failed", message)
    finally:
        if planner is not None:
            run["ai"]["calls"] = planner.calls
            try:
                planner.close()
            except Exception:
                run["limitations"].append("OCI client session cleanup failed.")
        run["finished_at"] = storage.now()
        run["duration_seconds"] = round(time.monotonic() - started, 2)
        if run["cleanup"] == "Not started":
            run["cleanup"] = "No browser context was opened"
        event(run["status"], f"Assessment {run['status']}; {len(run['findings'])} finding instances retained.")
        storage.export(redact(run, [key]))
