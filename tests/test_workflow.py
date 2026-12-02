"""Scope, direct Playwright, API isolation, and real LangChain-runtime tests.

The HTTP fixture acts as a local target/proxy. ZAP responses and model decisions
are synthetic; these tests do not claim a live ZAP or OCI assessment.
"""
import asyncio
import json
import select
import socket
import tempfile
import threading
import time
import unittest
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi.testclient import TestClient

from app import api, storage
from app.contracts import APICase, AssessmentRequest, validate_request
from app.core import redact, report_html
from app.mcp_tools import AssessmentError, history_request, pending_count


class Fixture(BaseHTTPRequestHandler):
    records = []
    def do_CONNECT(self):
        host, port = self.path.rsplit(':', 1)
        if host != '127.0.0.1' or int(port) not in getattr(self.server,'allowed_ports',{self.server.server_port}):
            self.send_error(403)
            return
        with socket.create_connection((host, int(port))) as upstream:
            self.send_response(200, 'Connection established')
            self.end_headers()
            while True:
                ready, _, _ = select.select([self.connection, upstream], [], [], 5)
                if not ready:
                    return
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    (upstream if source is self.connection else self.connection).sendall(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        status, headers = 200, {}
        if path == '/':
            body = b'''<html><head><title>Test application</title></head><body>
            <a href="/about">About</a><button onclick="fetch('/api/items')">Load data</button>
            <img src="http://127.0.0.1:9/blocked"></body></html>'''
            headers['Content-Type'] = 'text/html'
        elif path == '/redirect':
            status, body = 302, b''
            headers['Location'] = 'http://127.0.0.1:9/outside'
        elif path == '/cookie':
            body = b'{"ok":true}'
            headers['Set-Cookie'] = 'session=authenticated; Path=/'
        elif path == '/private':
            authorised = self.headers.get('Authorization') == 'Bearer fixture-secret' or 'session=authenticated' in self.headers.get('Cookie', '')
            status = 200 if authorised else 401
            body = json.dumps({'ok': authorised}).encode()
        elif path == '/api/items':
            body = b'{"items":[{"id":1}],"token":"fixture-secret"}'
        else:
            body = b'{"ok":true}'
        self.respond(status, body, headers)

    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length', '0')))
        self.respond(201, b'{"created":true}', {})

    def respond(self, status, body, headers):
        request_header = self.requestline+'\r\n'+str(self.headers)
        response_header = f'HTTP/1.1 {status} Test\r\n'+''.join(f'{k}: {v}\r\n' for k,v in headers.items())
        self.records.append({'requestHeader': request_header, 'responseHeader': response_header})
        self.send_response(status)
        self.send_header('Content-Type', headers.pop('Content-Type', 'application/json'))
        self.send_header('Content-Length', str(len(body)))
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class FakeZAP:
    async def list_tools(self):
        return SimpleNamespace(tools=[SimpleNamespace(name='zap_get_history', inputSchema={'properties': {'id': {'type':'string'}}})])

    async def call_tool(self, name, arguments=None):
        if name == 'zap_version':
            value = 'synthetic-ZAP'
        elif name == 'zap_get_passive_scan_status':
            value = 'Passive scan: idle\nRecords to scan: 0'
        elif name == 'zap_get_history':
            index = int(arguments['id'])-1
            if not 0 <= index < len(Fixture.records):
                return SimpleNamespace(isError=True)
            value = Fixture.records[index]
        else:
            raise AssertionError(name)
        return SimpleNamespace(isError=False, structuredContent=value)

    async def read_resource(self, uri):
        if uri == 'zap://history':
            value = {'count': len(Fixture.records)}
        elif uri == 'zap://alerts':
            value = [{'alertRef':'100-1', 'name':'<script>example</script>', 'risk':'Low'}]
        else:
            value = [{'historyRef':f'zap://history/{i+1}', 'evidence':'fixture-secret', 'description':'A test observation', 'solution':'Review headers'}
                     for i,record in enumerate(Fixture.records) if 'X-VAPT-Assessment' in record['requestHeader']]
        return SimpleNamespace(contents=[SimpleNamespace(text=json.dumps(value))])


class CoverageModel:
    """Controlled OCI responses; production still uses the actual OCI adapter."""
    def with_structured_output(self, schema):
        self.schema = schema
        return self

    async def ainvoke(self, messages):
        candidates = json.loads(messages[-1][1])['candidates']
        return self.schema(candidate_id=candidates[0]['id'],reason='Cover the highest-priority supplied candidate.')


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        Fixture.records = []
        self.tmp = tempfile.TemporaryDirectory()
        self.patches = [patch.object(storage,'DATA',Path(self.tmp.name)),
                        patch.dict('os.environ', {'ZAP_PROXY_URL':self.base})]
        @asynccontextmanager
        async def connect(*args):
            yield FakeZAP()
        self.patches.append(patch('app.worker.connect', connect))
        client=SimpleNamespace(base_client=SimpleNamespace(session=SimpleNamespace(close=lambda:None)))
        self.patches.append(patch('app.worker.create_model',return_value=(CoverageModel(),client,'synthetic-model')))
        for item in self.patches:
            item.start()
        self.client = TestClient(api.app)
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        for item in reversed(self.patches):
            item.stop()
        # All resources have stopped before TemporaryDirectory removes its own
        # verified, explicitly created temporary directory.
        self.assertEqual(Path(self.tmp.name).resolve().parent, Path(tempfile.gettempdir()).resolve())
        self.tmp.cleanup()

    def payload(self, **changes):
        body = {'request_id':str(uuid4()), 'target':self.base+'/',
                'api_cases':[{'id':'items', 'url':self.base+'/api/items',
                              'json_schema':{'type':'object','required':['items']}}],
                'authorized':True, 'cloud_consent':True, 'headed':False, 'zap_key':'fake-mcp-key',
                'max_actions':6,'max_requests':40,'replay_attempts':0,'minimisation_attempts':0}
        body.update(changes)
        return body

    def start(self, body):
        response = self.client.post('/assessments', json=body)
        self.assertEqual(response.status_code,202,response.text)
        return response.json()['id']

    def finish(self, ident, timeout=25):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            run=self.client.get('/assessments/'+ident).json()
            if run['finished_at'] and (storage.DATA/ident/'results.json').is_file():
                return run
            time.sleep(.05)
        self.fail('Assessment did not finish')

    def test_combined_oci_execution_redaction_exports_and_idempotence(self):
        body=self.payload(headers={'Authorization':'Bearer fixture-secret'})
        ident=self.start(body)
        run=self.finish(ident,timeout=50)
        self.assertEqual(run['status'],'completed',run['events'])
        self.assertTrue(run['coverage']['visits'])
        self.assertTrue(run['api_results'])
        self.assertTrue(run['ai']['calls'])
        self.assertTrue(run['ai']['decisions'])
        self.assertEqual((run['kind'],run['mode'],run['discovery']),('combined','oci',True))
        self.assertNotIn('fixture-secret',json.dumps(run))
        self.assertNotIn('fake-mcp-key',json.dumps(run))
        self.assertIn('closed',run['cleanup'])
        self.assertTrue(run['coverage']['zap_observed_urls'])
        self.assertNotIn('<script>',self.client.get(f'/assessments/{ident}/report').text)
        self.assertEqual(run,json.loads((storage.DATA/ident/'results.json').read_text()))
        self.assertEqual(self.client.post('/assessments',json=body).json()['id'],ident)

    def test_alternate_modes_and_removed_switches_are_rejected(self):
        for removed in ({'kind':'web'},{'kind':'api'},{'kind':'combined'},
                        {'mode':'deterministic'},{'mode':'oci'},{'discovery':False},{'discovery':True},
                        {'allowed_buttons':['Load data']}):
            response=self.client.post('/assessments',json=self.payload(**removed))
            self.assertEqual(response.status_code,422,response.text)
        properties=self.client.get('/openapi.json').json()['components']['schemas']['AssessmentRequest']['properties']
        self.assertFalse({'kind','mode','discovery','allowed_buttons'} & set(properties))

    def test_scope_consent_and_remote_schema_references_rejected(self):
        variants=[{'api_cases':[{'id':'outside','url':'http://127.0.0.1:9/'}]},
                  {'cloud_consent':False},
                  {'api_cases':[{'id':'remote','url':self.base+'/api/items','json_schema':{'$ref':'https://example.com/schema'}}]},
                  {'headers':{'Host':'other'}}]
        for changes in variants:
            response=self.client.post('/assessments',json=self.payload(**changes))
            self.assertEqual(response.status_code,400,response.text)
        for writes in (False,True):
            body=self.payload(api_cases=[{'id':'write','url':self.base+'/write','method':'POST'}],allow_writes=writes)
            self.assertEqual(self.client.post('/assessments',json=body).status_code,400)

    def test_unavailable_oci_stops_before_browser_execution(self):
        with patch('app.worker.create_model',side_effect=AssessmentError('OCI is unavailable.')):
            run=self.finish(self.start(self.payload()))
        self.assertEqual(run['status'],'failed')
        self.assertFalse(run['coverage']['requests'])
        self.assertFalse(run['ai']['decisions'])
        self.assertEqual(run['cleanup'],'No Playwright resources were opened')

    def test_invalid_oci_selection_stops_without_fixed_execution_fallback(self):
        class InvalidModel(CoverageModel):
            async def ainvoke(self,messages):
                return self.schema(candidate_id='not-a-candidate',reason='Invalid test choice')
        client=SimpleNamespace(base_client=SimpleNamespace(session=SimpleNamespace(close=lambda:None)))
        with patch('app.worker.create_model',return_value=(InvalidModel(),client,'synthetic-model')):
            run=self.finish(self.start(self.payload()),timeout=40)
        self.assertEqual(run['status'],'failed',run['events'])
        self.assertEqual(run['ai']['calls'],1)
        self.assertFalse(run['coverage']['requests'])
        self.assertFalse(run['ai']['decisions'])
        self.assertIn('closed',run['cleanup'])

    def test_deadline_preserves_partial_state(self):
        from app.worker import execute as execute_worker
        async def limited(run,*args):
            run['limits']['seconds']=.05
            await execute_worker(run,*args)
        with patch('app.api.execute',limited):
            run=self.finish(self.start(self.payload()))
        self.assertEqual(run['status'],'timed_out')
        self.assertIn('closed',run['cleanup'])

    def test_ui_has_one_workflow_and_submits_without_mode_fields(self):
        from streamlit.testing.v1 import AppTest
        from contextlib import contextmanager
        captured=[]
        def request(method,path,**kwargs):
            if method=='POST' and path=='/assessments':
                captured.append(kwargs['json'])
            return self.client.request(method,path,**kwargs)
        @contextmanager
        def client(**kwargs):
            yield SimpleNamespace(request=request)
        with patch('httpx.Client',client):
            screen=AppTest.from_file(str(Path(__file__).resolve().parents[1]/'ui.py')).run(timeout=20)
            self.assertFalse(screen.exception)
            screen.radio[0].set_value('New assessment').run()
            self.assertFalse(screen.exception)
            self.assertEqual([r.label for r in screen.radio],['Workspace'])
            labels=[c.label for c in screen.checkbox]
            self.assertNotIn('Automatic combined discovery',labels)
            self.assertFalse(any(i.label=='Permitted button names — one per line' for i in screen.text_area))
            for checkbox in screen.checkbox:
                if checkbox.label.startswith(('I am authorised','Allow selected redacted')):
                    checkbox.set_value(True)
            screen.button[-1].click().run(timeout=20)
            self.assertFalse(screen.exception)
        self.assertTrue(captured)
        self.assertFalse({'kind','mode','discovery','allowed_buttons','zap_discovery'} & set(captured[0]))
        # The endpoint receives the same workflow that actual UI submissions use.
        if self.client.app.state.task:
            self.client.post('/assessments/'+captured[0]['request_id']+'/cancel')


class ValidationTests(unittest.TestCase):
    def test_installed_zap_text_status(self):
        self.assertEqual(pending_count('Passive scan: running\nRecords to scan: 12'),12)
        with self.assertRaises(AssessmentError):
            pending_count('Unavailable')

    def test_openapi_import_respects_base_path_and_skips_required_parameters(self):
        body=AssessmentRequest(request_id=uuid4(),target='https://example.com/',authorized=True,cloud_consent=True,
            openapi={'openapi':'3.0.0','servers':[{'url':'/v1'}],'paths':{
                '/items':{'get':{'responses':{'200':{}}}},
                '/items/{id}':{'get':{'responses':{'200':{}}}}}})
        _,_,cases,notes,_=validate_request(body)
        self.assertEqual(cases[0].url,'https://example.com/v1/items')
        self.assertTrue(notes)

    def test_header_parser_and_report_escape(self):
        method,path,headers=history_request('GET /private HTTP/1.1\r\nHost: example.com\r\nX-VAPT-Assessment: abc\r\n')
        self.assertEqual((method,path,headers['x-vapt-assessment']),('GET','/private','abc'))
        self.assertNotIn('my-secret',redact('Authorization: Bearer my-secret'))


if __name__=='__main__':
    unittest.main()
