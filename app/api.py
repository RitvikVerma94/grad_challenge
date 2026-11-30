"""Local API. Run with one uvicorn worker; the MCP servers are shared resources."""
import asyncio
import os
from contextlib import asynccontextmanager
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, SecretStr

from app import storage
from app.core import LIMITATIONS, marked_url, origin, report_html, validate_url
from app.worker import execute


@asynccontextmanager
async def lifespan(app):
    storage.initialize()
    app.state.task = None
    app.state.active_id = None
    app.state.cancel_requested = False
    for run in storage.recent():
        if run["status"] in {"queued", "running"}:
            run["status"] = "failed"
            run["phase"] = "interrupted"
            run["finished_at"] = storage.now()
            run["events"].append({"time": storage.now(), "phase": "interrupted",
                                  "message": "Backend stopped. Restart the MCP servers before retrying."})
            storage.save(run)
            storage.export(run)
    yield
    if app.state.task and not app.state.task.done():
        app.state.task.cancel()
        await app.state.task


app = FastAPI(title="Local VAPT assessment", lifespan=lifespan)


class AssessmentRequest(BaseModel):
    request_id: UUID
    target: str
    api_url: str = ""
    authorized: Literal[True]
    zap_key: SecretStr = SecretStr("")
    mode: Literal["deterministic", "oci"] = "deterministic"
    cloud_consent: bool = False


def load(run_id: UUID):
    run = storage.get(str(run_id))
    if run is None:
        raise HTTPException(404, "Assessment not found")
    return run


def task_finished(task, run_id):
    # Handle a stop/shutdown that arrived before the coroutine's first step.
    if task.cancelled():
        run = storage.get(run_id)
        if run and run["status"] == "queued":
            run.update(status="cancelled", phase="cancelled", finished_at=storage.now(),
                       cleanup="No browser context was opened")
            storage.save(run)
            storage.export(run)
    else:
        task.exception()  # Retrieve unexpected persistence errors from the task.


@app.get("/health")
async def health():
    return {"status": "ok", "modes": ["deterministic", "oci"]}


@app.get("/assessments")
async def assessments():
    return [{k: run[k] for k in ("id", "target", "status", "started_at")}
            for run in storage.recent()]


@app.post("/assessments", status_code=202)
async def start(body: AssessmentRequest):
    run_id = str(body.request_id)
    previous = storage.get(run_id)
    if previous:
        if (previous["target"] != body.target or previous["api_url"] != body.api_url
                or previous["mode"] != body.mode):
            raise HTTPException(409, "This request ID was already used for a different target.")
        return {"id": run_id}
    if body.mode == "oci" and not body.cloud_consent:
        raise HTTPException(400, "Confirm that redacted lab observations may be sent to OCI.")
    if app.state.task and not app.state.task.done():
        raise HTTPException(409, "An assessment is already running.")
    if app.state.active_id:
        previous = storage.get(app.state.active_id)
        if previous and previous["cleanup"].startswith("Cleanup failed"):
            raise HTTPException(409, "Restart the MCP servers and backend after failed browser cleanup.")
    try:
        target = validate_url(body.target)
        urls = [target]
        if body.api_url:
            api_url = validate_url(body.api_url)
            if origin(api_url) != origin(target):
                raise ValueError("The API URL must have the same origin as the target.")
            if api_url not in urls:
                urls.append(api_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    if body.mode == "oci":
        urls = [target]  # OCI decides whether the optional API or discovered links add coverage.
    run = {
        "id": run_id, "target": target, "api_url": body.api_url, "urls": urls,
        "scope": "Same origin as target; local HTTP lab only",
        "status": "queued", "phase": "queued", "mode": body.mode,
        "started_at": storage.now(), "finished_at": None, "duration_seconds": None,
        "tools": {}, "events": [], "findings": [], "http_evidence": {},
        "coverage": {"requested_urls": [marked_url(u, run_id) for u in urls],
                     "visits": [], "zap_observed_urls": [], "blocked_origins": []},
        "limitations": list(LIMITATIONS), "cleanup": "Not started",
    }
    if body.mode == "oci":
        run["limitations"][0] = "OCI chooses up to two extra visits; all actions are validated locally."
        run["limitations"][2] = "Coverage includes the initial page and any selected same-origin candidates."
        run["limitations"].append("Redacted observations and up to 20 findings are sent to OCI; explanations are advisory.")
        run["limitations"].append("An OCI request already sent may finish after cancellation; no later tool actions execute.")
        run["ai"] = {"decisions": [], "explanations": [], "calls": 0}
    storage.save(run)
    key = body.zap_key.get_secret_value() or os.getenv("ZAP_MCP_KEY", "")
    app.state.active_id = run_id
    app.state.cancel_requested = False
    app.state.task = asyncio.create_task(execute(run, key))
    app.state.task.add_done_callback(lambda task: task_finished(task, run_id))
    return {"id": run_id}


@app.get("/assessments/{run_id}")
async def assessment(run_id: UUID):
    return load(run_id)


@app.post("/assessments/{run_id}/cancel")
async def cancel(run_id: UUID):
    run = load(run_id)
    if (app.state.active_id == str(run_id) and app.state.task and
            not app.state.task.done() and not app.state.cancel_requested):
        app.state.cancel_requested = True
        app.state.task.cancel()
        return {"status": "cancellation requested"}
    return {"status": run["status"]}


@app.get("/assessments/{run_id}/report")
async def report(run_id: UUID, format: Literal["html", "json"] = "html"):
    run = load(run_id)
    headers = {"Content-Disposition": f'attachment; filename="assessment-{run_id}.{format}"'}
    if format == "json":
        return JSONResponse(run, headers=headers)
    return HTMLResponse(report_html(run), headers=headers)
