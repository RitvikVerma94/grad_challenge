"""Assessment lifecycle, one background job, and bounded cleanup."""
import asyncio
import os
import time
from contextlib import AsyncExitStack

from app import storage
from app.core import redact
from app.mcp_tools import AssessmentError, call, collect, connect, history_last_id, wait_passive
from app.oci_ai import create_model
from app.blackbox import BlackBoxTools
from app.discovery import Policy, DiscoveryStore
from app.workflow import AssessmentWorkflow


def safe_error(exc):
    if isinstance(exc, AssessmentError):
        return str(exc)
    for child in getattr(exc, 'exceptions', []):
        message = safe_error(child)
        if message:
            return message
    return None


async def execute(run, key, headers=None, private=None):
    headers = headers or {}
    private = private or {}
    secrets = [key] + list(headers.values())
    secrets += [value.split(' ', 1)[-1] for value in headers.values() if value.lower().startswith('bearer ')]
    for identity in private.get('identities',[]):
        from app.contracts import identity_secret_values
        secrets.extend(identity_secret_values(identity))
    started = time.monotonic()
    model_client = None
    model = None
    engine = None
    closed_message = 'Playwright API request contexts and driver closed' if run.get('assessment_type') == 'api' else 'Playwright browser, request contexts and driver closed'

    def event(phase, message):
        run['phase'] = phase
        run['events'].append({'time': storage.now(), 'phase': phase, 'message': redact(message, secrets)})
        storage.save(redact(run, secrets))

    run['status'] = 'running'
    event('preparing', 'Connecting to ZAP and preparing direct Playwright tools.')
    try:
        async with asyncio.timeout(run['limits']['seconds']):
            model, model_client, model_id = create_model()
            run['ai']['model_id'] = model_id
            async with AsyncExitStack() as stack:
                zap = await stack.enter_async_context(connect(os.getenv('ZAP_MCP_URL', 'http://127.0.0.1:8282'), key))
                run['tools']['ZAP'] = await call(zap, 'zap_version')
                run['coverage']['history_start'] = await history_last_id(zap)
                engine = BlackBoxTools(run,headers,secrets,event,private,Policy(run),DiscoveryStore(run,secrets,event))
                try:
                    await engine.start()
                    run['cleanup'] = 'Playwright cleanup pending'

                    async def zap_results():
                        engine.paused = True
                        await wait_passive(zap, event)
                        result = await collect(zap, run, event, secrets)
                        return result

                    workflow = AssessmentWorkflow(engine,model,zap,zap_results)
                    await workflow.run_graph()
                    run['status'] = 'completed'
                    if workflow and workflow.cleanup_errors:
                        run['status'] = 'failed'
                        run['limitations'].append('Disposable-data cleanup failed; manual cleanup is required for: '+', '.join(workflow.cleanup_errors))
                finally:
                    cleanup = asyncio.create_task(asyncio.wait_for(engine.close(), timeout=15))
                    try:
                        try:
                            await asyncio.shield(cleanup)
                        except asyncio.CancelledError:
                            await cleanup
                            run['cleanup'] = closed_message
                            raise
                        run['cleanup'] = closed_message
                    except Exception:
                        run['cleanup'] = 'Cleanup failed; restart the backend before another assessment'
                        if run['status'] == 'completed':
                            run['status'] = 'failed'
                        event('cleanup', run['cleanup'])
    except asyncio.CancelledError:
        run['status'] = 'cancelled'
        event('cancelled', 'Assessment stopped. Collected evidence and partial coverage are retained.')
    except TimeoutError:
        run['status'] = 'timed_out'
        event('timed_out', 'The assessment exceeded its time limit. Partial results are retained.')
    except Exception as exc:
        run['status'] = 'failed'
        event('failed', safe_error(exc) or (
            f'Execution failed ({type(exc).__name__}). Check target access, the local OCI profile, ZAP, and certificate trust.'))
    finally:
        if model is not None and callable(getattr(model, 'aclose', None)):
            try:
                await model.aclose()
            except Exception:
                run['limitations'].append('OCI async client cleanup failed.')
        if model_client is not None:
            try:
                model_client.base_client.session.close()
            except Exception:
                run['limitations'].append('OCI client cleanup failed.')
        run['finished_at'] = storage.now()
        run['duration_seconds'] = round(time.monotonic()-started, 2)
        if run['cleanup'] == 'Not started':
            run['cleanup'] = 'No Playwright resources were opened'
        event(run['status'], f"Assessment {run['status']}; {len(run['findings'])} scanner findings and {len(run['api_results'])} API test results retained.")
        storage.export(redact(run, secrets))
