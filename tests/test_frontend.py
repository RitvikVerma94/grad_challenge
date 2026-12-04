"""Real Chrome against built React and FastAPI; the assessment worker is a test double.

The HTTP bridge exposes TestClient so tests never use the user's database or OCI/ZAP.
Build frontend first: cd frontend && npm ci && npm run build.
"""
import asyncio
import base64
import json
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from playwright.sync_api import sync_playwright, expect

from app import api, storage


class Bridge(BaseHTTPRequestHandler):
    def request(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        response = self.server.client.request(self.command, self.path, content=body,
                                              headers={'Content-Type': self.headers.get('Content-Type', '')})
        self.send_response(response.status_code)
        for key, value in response.headers.items():
            if key.lower() not in {'content-length', 'transfer-encoding', 'content-encoding'}:
                self.send_header(key, value)
        self.send_header('Content-Length', str(len(response.content)))
        self.end_headers()
        self.wfile.write(response.content)

    do_GET = request
    do_POST = request

    def log_message(self, *args):
        pass


class FrontendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved_data = patch.object(storage, 'DATA', Path(self.tmp.name))
        self.saved_data.start()
        self.captured = []
        self.hold = False

        async def worker(run, key, headers, private):
            self.captured.append({'run': run, 'key': key, 'headers': headers, 'private': private})
            run.update(status='running', phase='discover')
            storage.save(run)
            if self.hold:
                try:
                    await asyncio.sleep(60)
                except asyncio.CancelledError:
                    run.update(status='cancelled', phase='cancelled', finished_at=storage.now(), cleanup='Test resources closed')
                    storage.save(run)
                    storage.export(run)
                    return
            self.complete(run)

        self.worker_patch = patch('app.api.execute', worker)
        self.worker_patch.start()
        self.client = TestClient(api.app).__enter__()
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Bridge)
        self.server.client = self.client
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f'http://127.0.0.1:{self.server.server_port}'
        self.playwright = sync_playwright().start()
        self.browser = self.playwright.chromium.launch(channel='chrome', headless=True)
        self.context = self.browser.new_context(accept_downloads=True, viewport={'width': 1440, 'height': 1000})
        self.page = self.context.new_page()
        self.errors = []
        self.page.on('pageerror', lambda error: self.errors.append(str(error)))
        self.page.goto(self.base)
        expect(self.page.get_by_role('img', name='Oracle', exact=True)).to_be_visible()
        expect(self.page.get_by_text('Internal project', exact=False)).not_to_be_visible()
        expect(self.page.get_by_text('Execution limits', exact=True)).not_to_be_attached()
        self.assertEqual(self.page.locator('input[name=max_actions], input[name=max_requests], input[name=timeout_seconds]').count(), 0)
        expect(self.page.get_by_text('OCI AI · LangChain · Playwright · ZAP', exact=True)).not_to_be_visible()
        self.assertEqual(self.page.get_by_role('navigation', name='Workspace').get_by_role('button').all_text_contents(),
                         ['Overview', 'Browser assessment', 'API assessment', 'Combined assessment'])

    def tearDown(self):
        self.browser.close()
        self.playwright.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.client.__exit__(None, None, None)
        self.worker_patch.stop()
        self.saved_data.stop()
        self.tmp.cleanup()
        self.assertEqual(self.errors, [])

    def complete(self, run):
        result = {'case_id': 'catalog', 'variant': 'observed', 'method': 'GET', 'url': run['target'] + 'api/catalog',
                  'status': 200, 'duration_ms': 12, 'body_bytes': 12, 'passed': True, 'expectation_source': 'observed',
                  'checks': [{'name': 'Response observed', 'passed': True}], 'body_preview': '{"items":[]}',
                  'response_headers': {'content-type': 'application/json'}}
        finding = {'severity': 'Low', 'title': '<script>sample finding</script>', 'method': 'GET', 'url': run['target'],
                   'rule': '100-1', 'confidence': 'High', 'status': 'scanner-reported', 'source': 'ZAP',
                   'description': 'Test description', 'evidence': '<img src=x onerror=alert(1)>', 'remediation': 'Test remediation'}
        run.update(status='completed', phase='completed', finished_at=storage.now(), duration_seconds=2,
                   cleanup='Test resources closed', api_results=[result], findings=[finding])
        result['diagnostic_ids'] = ['diagnostic-1']
        run['diagnostics'] = [{'id':'diagnostic-1','kind':'console_error','message':'<script>synthetic detail</script>',
                              'identity':'anonymous','action_id':'action-1','phase':'execution'}]
        run['api_results'].append({**result, 'case_id':'missing-contract', 'passed':None, 'outcome':'inconclusive',
            'test_category':'negative', 'checks':[{'check':'Documented response expectation','passed':None}],
            'expectation_note':'No rejection contract supplied.'})
        run['events'] = [{'time': storage.now(), 'phase': 'completed', 'message': 'Synthetic worker finished'}]
        run['ai'] = {'summary': 'Synthetic agent outcome', 'decisions': [{'action': 'visit', 'reason': 'Test candidate'}]}
        run['coverage']['summary'] = {'states': 1, 'discovered': 1, 'observed': 1, 'tested': 1, 'unexplored': 0}
        run['coverage']['stop_reason'] = 'Synthetic test complete'
        run['discovery_data']['operations'] = [{'id': 'op-1', 'method': 'GET', 'path': '/api/catalog', 'observed': True, 'tested': True}]
        run['discovery_data']['assertions'] = [{'id': 'a-1', 'status': 'failed', 'reproducibility': 'reproduced', 'reduced_steps': ['submit']}]
        run['discovery_data']['replays'] = [{'id': 'replay-1', 'outcome': 'reproduced'}]
        folder = storage.DATA / run['id'] / 'evidence'
        folder.mkdir(parents=True)
        (folder / 'state.png').write_bytes(base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='))
        with zipfile.ZipFile(folder / 'trace.zip', 'w') as archive:
            archive.writestr('test.txt', 'Synthetic archive for download testing; not a Playwright trace.')
        run['artifacts'] = [{'name': 'state.png', 'kind': 'screenshot'}, {'name': 'trace.zip', 'kind': 'trace', 'identity': 'anonymous'}]
        storage.save(run)
        storage.export(run)

    def start(self):
        self.page.get_by_role('button', name='Combined assessment', exact=True).click()
        self.page.get_by_label('I am authorised').check()
        self.page.get_by_label('Allow selected redacted').check()
        self.page.get_by_role('button', name='Start assessment', exact=True).click()
        expect(self.page.get_by_role('heading', name='Assessment workspace')).to_be_visible()

    def test_full_form_payload_reaches_existing_backend(self):
        page = self.page
        page.get_by_text('Local connection', exact=True).click()
        page.get_by_label('ZAP MCP key', exact=True).fill('synthetic-key')
        page.get_by_role('button', name='Combined assessment', exact=True).click()
        page.get_by_label('Additional test identities', exact=True).fill('1')
        page.get_by_label('Identity ID', exact=True).fill('owner')
        page.get_by_label('Login page URL', exact=False).fill('http://127.0.0.1:8765/login')
        page.get_by_label('Username', exact=True).fill('alice')
        page.get_by_label('Password', exact=True).fill('fixture-password')
        page.get_by_label('Exact permitted login POST URL', exact=True).fill('http://127.0.0.1:8765/api/login')
        page.get_by_text('Optional API expectations', exact=True).click()
        page.get_by_label('Number of API expectations', exact=True).fill('2')
        first = page.get_by_text('API expectation 1', exact=True).locator('..')
        second = page.get_by_text('API expectation 2', exact=True).locator('..')
        first.get_by_label('Test ID', exact=True).fill('catalog')
        first.get_by_label('Endpoint URL', exact=True).fill('http://127.0.0.1:8765/api/catalog')
        first.get_by_label('JSON request body (optional)', exact=True).fill('{}')
        first.get_by_label('This endpoint requires authentication', exact=False).check()
        first.get_by_text('Response checks (optional)', exact=True).click()
        first.get_by_label('Expected JSON schema (optional)', exact=True).fill('{"type":"object"}')
        first.get_by_label('Response-time limit', exact=False).fill('5000')
        second.get_by_label('Test ID', exact=True).fill('health')
        second.get_by_label('Endpoint URL', exact=True).fill('http://127.0.0.1:8765/api/me')
        second.get_by_label('Expected status', exact=True).fill('401')
        page.get_by_label('Import OpenAPI JSON / YAML (optional)', exact=True).set_input_files({
            'name': 'api.yaml', 'mimeType': 'application/yaml', 'buffer': b'openapi: 3.0.0\ninfo: {title: Fixture, version: "1"}\npaths: {}\n'})
        page.get_by_text('Form journeys, ownership rules and discovery options', exact=True).click()
        root = Path(__file__).resolve().parents[1]
        page.get_by_label('Form journeys (JSON list)', exact=True).fill((root / 'examples/fixture_journeys.json').read_text())
        # The fixture rule names another identity; use a corresponding anonymous comparison here.
        rules = json.loads((root / 'examples/fixture_access_rules.json').read_text())
        for rule in rules:
            rule['denied'] = ['anonymous']
        page.get_by_label('Role and ownership rules (JSON list)', exact=True).fill(json.dumps(rules))
        page.get_by_label('Retain local Playwright traces', exact=False).check()
        page.get_by_text('Scope, credentials, and evidence', exact=True).click()
        page.get_by_label('API headers (JSON object)', exact=False).fill('{"X-Test":"fixture-header"}')
        page.get_by_label('Bearer token (optional)', exact=True).fill('fixture-token')
        page.get_by_label('Allow configured disposable-data', exact=False).check()
        page.get_by_label('Retain page screenshots', exact=False).check()
        page.get_by_label('Show the browser while assessing', exact=True).uncheck()
        page.get_by_label('I am authorised').check()
        page.get_by_label('Allow selected redacted').check()
        page.get_by_role('button', name='Start assessment', exact=True).click()
        expect(page.get_by_role('heading', name='Assessment workspace')).to_be_visible()
        expect(page.get_by_text('Synthetic agent outcome', exact=True)).to_be_visible()
        self.assertEqual(len(self.captured), 1)
        captured = self.captured[0]
        self.assertEqual(captured['key'], 'synthetic-key')
        self.assertEqual(captured['headers']['Authorization'], 'Bearer fixture-token')
        self.assertEqual(captured['private']['identities'][0]['fields']['#password'], 'fixture-password')
        self.assertEqual(captured['private']['openapi']['openapi'], '3.0.0')
        run = captured['run']
        self.assertEqual(run['limits'], {'actions': 30, 'requests': 150, 'seconds': 300})
        self.assertEqual(run['discovery_settings']['excluded_paths'], ['/logout', '/signout'])
        self.assertEqual(len(run['api_cases']), 2)
        self.assertEqual([(case['id'], case['expected_status']) for case in run['api_cases']], [('catalog', 200), ('health', 401)])
        self.assertEqual(run['api_cases'][0]['max_ms'], 5000)
        self.assertEqual(run['api_cases'][0]['json_schema'], {'type': 'object'})
        settings = run['discovery_settings']
        self.assertEqual([settings[key] for key in ['max_states','max_depth','replay_attempts','minimisation_attempts','generated_examples']], [40,8,2,5,2])
        self.assertTrue(settings['journeys'] and settings['access_rules'] and settings['traces'])
        saved = self.client.get('/assessments/' + run['id']).text
        for secret in ['fixture-password', 'fixture-token', 'synthetic-key']:
            self.assertNotIn(secret, saved)
        self.assertEqual(page.evaluate('localStorage.length + sessionStorage.length'), 0)

    def test_assessment_pages_show_relevant_forms_and_submit_the_selected_type(self):
        page = self.page
        for label in ['Browser assessment', 'API assessment', 'Combined assessment']:
            page.get_by_role('button', name=label, exact=True).click()
            expect(page.get_by_role('heading', name=label, exact=True)).to_be_visible()
            expect(page.get_by_label('Application / API base URL', exact=True)).to_be_visible()
            expect(page.get_by_text('This assessment currently includes both browser and API checks.', exact=True)).not_to_be_attached()
            page.reload()
            expect(page.get_by_role('heading', name=label, exact=True)).to_be_visible()
            kind = {'Browser assessment':'browser', 'API assessment':'api', 'Combined assessment':'combined'}[label]
            if kind == 'browser':
                expect(page.get_by_text('Optional API expectations', exact=True)).not_to_be_attached()
                expect(page.get_by_label('Role and ownership rules (JSON list)', exact=True)).not_to_be_attached()
            elif kind == 'api':
                expect(page.get_by_label('Form journeys (JSON list)', exact=True)).not_to_be_attached()
                expect(page.get_by_label('Show the browser while assessing', exact=True)).not_to_be_attached()
                page.get_by_label('Additional test identities', exact=True).fill('1')
                expect(page.get_by_label('Login page URL', exact=False)).not_to_be_attached()
            page.get_by_label('I am authorised').check()
            page.get_by_label('Allow selected redacted').check()
            page.get_by_role('button', name='Start assessment', exact=True).click()
            expect(page.get_by_text('Synthetic agent outcome', exact=True)).to_be_visible()
            self.assertEqual(self.captured[-1]['run']['assessment_type'], kind)
            if kind == 'browser':
                expect(page.get_by_role('tab', name='API tests', exact=True)).not_to_be_attached()
            else:
                expect(page.get_by_role('tab', name='API tests', exact=True)).to_be_visible()
        self.assertEqual(len(self.captured), 3)

    def test_api_count_validation_and_field_descriptions(self):
        page = self.page
        page.get_by_text('Local connection', exact=True).click()
        page.get_by_role('button', name='Combined assessment', exact=True).click()
        page.get_by_label('Additional test identities', exact=True).fill('1')
        page.get_by_text('Optional API expectations', exact=True).click()
        count = page.get_by_label('Number of API expectations', exact=True)
        count.fill('2')
        first = page.get_by_text('API expectation 1', exact=True).locator('..')
        second = page.get_by_text('API expectation 2', exact=True).locator('..')
        first.get_by_label('Endpoint URL', exact=True).fill('http://127.0.0.1:8765/api/catalog')
        second.get_by_label('Endpoint URL', exact=True).fill('http://127.0.0.1:8765/api/me')
        # Changing the count keeps earlier API values and removes unused inputs.
        count.fill('1')
        expect(first.get_by_label('Endpoint URL', exact=True)).to_have_value('http://127.0.0.1:8765/api/catalog')
        expect(second).not_to_be_attached()
        count.fill('2')
        second.get_by_label('Endpoint URL', exact=True).fill('http://127.0.0.1:8765/api/me')
        second.get_by_label('Test ID', exact=True).fill('api_1')
        for title in ['Response checks (optional)', 'Form journeys, ownership rules and discovery options', 'Scope, credentials, and evidence']:
            for section in page.get_by_text(title, exact=True).all():
                section.click()
        # Every assessment input and the connection key have a nonempty linked description.
        missing = page.locator('main input, main select, main textarea, .connection-panel input').evaluate_all('''elements => elements.filter(el => {
            const id = el.getAttribute('aria-describedby');
            return !id || !document.getElementById(id)?.textContent.trim();
        }).map(el => el.name || el.id)''')
        self.assertEqual(missing, [])
        for name in ['journeys', 'access_rules', 'headers']:
            field = page.locator(f'textarea[name={name}]')
            expect(field).to_have_value('')
            placeholder = field.get_attribute('placeholder')
            self.assertTrue(placeholder.startswith('Example:\n'))
            example = json.loads(placeholder.removeprefix('Example:\n'))
            self.assertTrue(example)
        page.get_by_label('I am authorised').check()
        page.get_by_label('Allow selected redacted').check()
        page.get_by_role('button', name='Start assessment', exact=True).click()
        expect(page.get_by_role('alert')).to_have_text('Give each API expectation a unique Test ID.')
        self.assertEqual(self.captured, [])

    def test_results_downloads_history_and_responsive_layout(self):
        self.start()
        page = self.page
        expect(page.get_by_text('Synthetic agent outcome', exact=True)).to_be_visible()
        page.get_by_role('tab', name='API tests', exact=True).click()
        expect(page.get_by_text('INCONCLUSIVE · missing-contract', exact=False)).to_be_visible()
        self.assertEqual(page.get_by_text('Failed API tests', exact=True).locator('..').locator('strong').inner_text(), '0')
        page.get_by_text('OBSERVED · catalog', exact=False).click()
        expect(page.get_by_text('Response observed', exact=True)).to_be_visible()
        page.get_by_role('tab', name='Scanner findings', exact=True).click()
        page.get_by_text('Low · <script>sample finding</script>', exact=True).click()
        expect(page.get_by_text('Test remediation', exact=True)).to_be_visible()
        self.assertEqual(page.locator('#result-panel script, #result-panel img').count(), 0)
        page.get_by_label('Low', exact=True).uncheck()
        expect(page.get_by_text('Low · <script>sample finding</script>', exact=True)).not_to_be_visible()
        page.get_by_role('tab', name='Evidence', exact=True).click()
        expect(page.get_by_role('img', name='Captured application state: state.png', exact=True)).to_be_visible()
        with page.expect_download() as download:
            page.get_by_role('link', name='Download trace.zip', exact=True).click()
        with zipfile.ZipFile(download.value.path()) as archive:
            self.assertIn('test.txt', archive.namelist())
        with page.expect_download() as download:
            page.get_by_role('link', name='Download state.png', exact=True).click()
        self.assertTrue(Path(download.value.path()).read_bytes().startswith(b'\x89PNG'))
        page.get_by_role('tab', name='Diagnostics', exact=True).click()
        expect(page.get_by_role('cell', name='<script>synthetic detail</script>', exact=True)).to_be_visible()
        self.assertEqual(page.locator('#result-panel script').count(), 0)
        page.get_by_role('tab', name='Coverage', exact=True).click()
        expect(page.get_by_role('heading', name='Combined coverage')).to_be_visible()
        page.get_by_text('Assertions and reduced journeys', exact=True).click()
        expect(page.get_by_role('cell', name='reproduced', exact=True)).to_be_visible()
        page.get_by_role('tab', name='Reports', exact=True).click()
        for format in ['HTML', 'JSON']:
            with page.expect_download() as download:
                page.get_by_role('link', name='Download ' + format, exact=True).click()
            content = Path(download.value.path()).read_text(encoding='utf-8')
            self.assertIn('Synthetic agent outcome', content)
        # Hash navigation and direct reload retain the selected assessment.
        page.reload()
        expect(page.get_by_role('heading', name='Assessment workspace')).to_be_visible()
        page.get_by_role('button', name='Overview', exact=True).click()
        expect(page.get_by_role('button', name='Open assessment', exact=False)).to_be_visible()
        output = Path(__file__).resolve().parents[1] / 'data' / 'frontend-validation'
        output.mkdir(exist_ok=True)
        page.screenshot(path=str(output / 'overview-desktop.png'), full_page=True)
        page.get_by_role('button', name='Open assessment', exact=False).click()
        expect(page.get_by_role('heading', name='Assessment workspace')).to_be_visible()
        page.set_viewport_size({'width': 390, 'height': 844})
        page.screenshot(path=str(output / 'assessment-mobile.png'), full_page=True)
        self.assertTrue(page.evaluate('document.documentElement.scrollWidth <= innerWidth'))

    def test_required_consent_invalid_json_and_cancellation(self):
        self.hold = True
        page = self.page
        page.get_by_role('button', name='Combined assessment', exact=True).click()
        page.get_by_role('button', name='Start assessment', exact=True).click()
        self.assertEqual(self.captured, [])
        page.get_by_label('I am authorised').check()
        page.get_by_label('Allow selected redacted').check()
        page.get_by_text('Form journeys, ownership rules and discovery options', exact=True).click()
        page.get_by_label('Form journeys (JSON list)', exact=True).fill('not-json')
        page.get_by_role('button', name='Start assessment', exact=True).click()
        expect(page.get_by_role('alert')).to_contain_text('Invalid JSON or YAML')
        self.assertEqual(self.captured, [])
        page.get_by_label('Form journeys (JSON list)', exact=True).fill('[]')
        page.get_by_role('button', name='Start assessment', exact=True).click()
        expect(page.get_by_role('button', name='Stop assessment', exact=True)).to_be_visible()
        page.get_by_role('button', name='Stop assessment', exact=True).click()
        expect(page.get_by_text('Cleanup: Test resources closed', exact=True)).to_be_visible(timeout=10000)
        expect(page.get_by_text('Assessment incomplete.', exact=False)).to_be_visible()
        self.assertEqual(len(self.captured), 1)


if __name__ == '__main__':
    unittest.main()
