"""Local API, persistent assessment state, and one job at a time."""
import asyncio
import hashlib
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app import storage
from app.contracts import AssessmentRequest, validate_request, identity_secret_values
from app.core import redact, report_html
from app.worker import execute


@asynccontextmanager
async def lifespan(app):
    storage.initialize()
    app.state.task = None
    app.state.active_id = None
    app.state.cancel_requested = False
    for run in storage.recent():
        if run['status'] in {'queued', 'running'}:
            run.update(status='failed', phase='interrupted', finished_at=storage.now())
            run['events'].append({'time': storage.now(), 'phase': 'interrupted', 'message': 'Backend stopped; this assessment was interrupted.'})
            if run.get('discovery'):
                for candidate in run.get('discovery_data',{}).get('queue',[]):
                    if candidate['status']=='running':
                        candidate['status']='inconclusive'
                run['limitations'].append('Interrupted write journeys may require manual data cleanup. Saved checkpoints do not automatically replay in-flight actions.')
            storage.save(run)
            storage.export(run)
    yield
    if app.state.task and not app.state.task.done():
        app.state.task.cancel()
        try:
            await app.state.task
        except asyncio.CancelledError:
            pass


app = FastAPI(title='Application Assurance', lifespan=lifespan)


def load(run_id):
    run = storage.get(str(run_id))
    if run is None:
        raise HTTPException(404, 'Assessment not found')
    return run


def task_finished(task, run_id):
    if task.cancelled():
        run = storage.get(run_id)
        if run and run['status'] == 'queued':
            run.update(status='cancelled', phase='cancelled', finished_at=storage.now(), cleanup='No resources were opened')
            storage.save(run)
            storage.export(run)
    else:
        task.exception()


@app.get('/health')
async def health():
    return {'status': 'ok', 'version': 5, 'execution': 'oci-discovery',
            'assessment_types': ['browser', 'api', 'combined'],
            'playwright': 'direct', 'workflow':'langgraph', 'discovery':True}


@app.get('/assessments')
async def assessments():
    return [{k: run.get(k) for k in ('id', 'target', 'status', 'started_at', 'mode', 'kind')} |
            {'findings': len(run['findings']), 'api_tests': len(run.get('api_results', []))}
            for run in storage.recent()]


@app.post('/assessments', status_code=202)
async def start(body: AssessmentRequest):
    run_id = str(body.request_id)
    # Secrets do not enter the saved request or its identity fingerprint.
    public_input = body.model_dump(mode='json', exclude={'zap_key', 'headers', 'identities'})
    public_input['identities'] = [i.model_dump(mode='json', exclude={'headers', 'fields'}) for i in body.identities]
    fingerprint = hashlib.sha256(json.dumps(public_input, sort_keys=True).encode()).hexdigest()
    previous = storage.get(run_id)
    if previous:
        if previous.get('request_fingerprint') != fingerprint:
            raise HTTPException(409, 'This request ID was already used for different assessment settings.')
        return {'id': run_id}
    if app.state.task and not app.state.task.done():
        raise HTTPException(409, 'An assessment is already running.')
    if app.state.active_id and load(app.state.active_id)['cleanup'].startswith('Cleanup failed'):
        raise HTTPException(409, 'Restart the backend after failed Playwright cleanup.')
    try:
        target, scopes, cases, notes, headers = validate_request(body)
    except Exception as exc:
        message = str(exc) if isinstance(exc, ValueError) else 'Invalid API test, JSON schema, or OpenAPI document.'
        raise HTTPException(400, message) from None
    run = {
        'id': run_id, 'request_fingerprint': fingerprint, 'target': target,
        'goal': body.goal, 'assessment_type': body.assessment_type, 'kind': body.assessment_type,
        'mode': 'oci', 'execution_engine': 'langgraph-oci-discovery',
        'discovery': True,
        'allow_writes': body.allow_writes,
        'discovery_settings': {
            'identities': public_input['identities'],
            'journeys': [j.model_dump() for j in body.journeys],
            'access_rules': [r.model_dump() for r in body.access_rules],
            'excluded_paths': body.excluded_paths, 'traces': body.traces,
            'max_states': body.max_states,
            'max_depth': body.max_depth, 'replay_attempts': body.replay_attempts,
            'minimisation_attempts': body.minimisation_attempts,
            'generated_examples': body.generated_examples,
        },
        'discovery_data': {k: [] for k in ('states', 'edges', 'operations', 'queue', 'assertions', 'replays', 'resources', 'adapters')},
        'allowed_origins': scopes,
        'api_cases': [c.model_dump() for c in cases],
        'header_names': list(headers), 'headed': body.headed, 'screenshots': body.screenshots,
        'limits': {'actions': body.max_actions, 'requests': body.max_requests, 'seconds': body.timeout_seconds},
        'status': 'queued', 'phase': 'queued', 'started_at': storage.now(), 'finished_at': None,
        'duration_seconds': None, 'tools': {}, 'events': [], 'findings': [], 'api_results': [],
        'http_evidence': {}, 'artifacts': [], 'diagnostics': [], 'cleanup': 'Not started',
        'ai': {'decisions': [], 'summary': '', 'calls': 0},
        'coverage': {'visits': [], 'requests': [], 'blocked_requests': [], 'zap_observed_urls': []},
        'limitations': [
            'Base-URL discovery is bounded, not exhaustive. Coverage states are independent dimensions.',
            'Only configured disposable-data write journeys and exact login requests are permitted.',
            'Unknown form values, ambiguous controls, redirects and unsupported login flows remain blocked.',
            'Observed API examples are smoke observations, not inferred business contracts.',
            'An identity login requires its configured success selector; arbitrary SSO/MFA is not automated.',
            'Replay restores browser identities and declared prerequisites, not arbitrary server state.',
            'Traces contain unredacted application data and may contain credentials; they remain local and opt-in.',
            'ZAP scanner findings remain scanner-reported; replay classification applies to executable assertions.',
            'Independent ZAP crawlers are disabled unless a policy-enforcing transport adapter is available.',
            'Exploration is capped at 180 requests to retain bounded ZAP correlation and cleanup headroom.',
        ] + notes,
    }
    key = body.zap_key.get_secret_value() or os.getenv('ZAP_MCP_KEY', '')
    secrets = [key] + list(headers.values())
    secrets += [value.split(' ', 1)[-1] for value in headers.values() if value.lower().startswith('bearer ')]
    for identity in body.identities:
        secrets.extend(identity_secret_values(identity.model_dump()))
    storage.save(redact(run, secrets))
    app.state.active_id = run_id
    app.state.cancel_requested = False
    private = {'identities': [{**i.model_dump(exclude={'headers','fields'}),
                              'headers': {k:v.get_secret_value() for k,v in i.headers.items()},
                              'fields': {k:v.get_secret_value() for k,v in i.fields.items()}} for i in body.identities],
               'openapi': body.openapi}
    app.state.task = asyncio.create_task(execute(run, key, headers, private))
    app.state.task.add_done_callback(lambda task: task_finished(task, run_id))
    return {'id': run_id}


@app.get('/assessments/{run_id}')
async def assessment(run_id: UUID):
    return load(run_id)


@app.post('/assessments/{run_id}/cancel')
async def cancel(run_id: UUID):
    run = load(run_id)
    if app.state.active_id == str(run_id) and app.state.task and not app.state.task.done() and not app.state.cancel_requested:
        app.state.cancel_requested = True
        app.state.task.cancel()
        return {'status': 'cancellation requested'}
    return {'status': run['status']}


@app.get('/assessments/{run_id}/report')
async def report(run_id: UUID, format: str = 'html'):
    run = load(run_id)
    if format not in {'html', 'json'}:
        raise HTTPException(400, 'Choose html or json')
    headers = {'Content-Disposition': f'attachment; filename="assessment-{run_id}.{format}"'}
    return JSONResponse(run, headers=headers) if format == 'json' else HTMLResponse(report_html(run), headers=headers)


@app.get('/assessments/{run_id}/evidence/{name}')
async def evidence(run_id: UUID, name: str):
    run = load(run_id)
    if name not in {item['name'] for item in run.get('artifacts', [])} or '/' in name or '\\' in name:
        raise HTTPException(404, 'Evidence not found')
    path = storage.DATA / str(run_id) / 'evidence' / name
    if not path.is_file():
        raise HTTPException(404, 'Evidence file not found')
    return FileResponse(path, media_type='application/zip' if name.endswith('.zip') else 'image/png',
                        headers={'Cache-Control': 'no-store'}, filename=name)


# React uses hash navigation, so the existing API paths stay unchanged.
FRONTEND = Path(__file__).resolve().parents[1] / 'frontend' / 'dist'


@app.get('/', include_in_schema=False)
async def dashboard():
    index = FRONTEND / 'index.html'
    if not index.is_file():
        return HTMLResponse('<h1>Build the dashboard first</h1><p>In the frontend directory, run npm ci, then npm run build. The assessment API is available.</p>', status_code=503)
    return FileResponse(index, headers={'Cache-Control': 'no-cache'})


app.mount('/assets', StaticFiles(directory=FRONTEND / 'assets', check_dir=False), name='frontend-assets')
