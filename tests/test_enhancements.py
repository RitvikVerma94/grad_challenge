"""Fair scheduling, generated input expectations and real browser diagnostics."""
import json
import threading
import unittest
from types import SimpleNamespace
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from app.scheduler import shortlist, describe
from app.schema_tests import generate_cases
from app.core import report_html
from app.blackbox import BlackBoxTools
import test_workflow as fixtures


def specification(base, rejection=True):
    responses = {'200': {'description': 'Items returned', 'content': {'application/json': {
        'schema': {'type': 'object', 'required': ['items']}}}}}
    if rejection:
        responses['400'] = {'description': 'Invalid limit'}
    return {'openapi': '3.0.3', 'info': {'title': 'Read API', 'version': '1'},
        'servers': [{'url': base}], 'paths': {'/api/items': {'get': {
            'parameters': [{'name': 'limit', 'in': 'query', 'required': True,
                'schema': {'type': 'integer', 'minimum': 1, 'maximum': 3}}],
            'responses': responses}}}}


class SchedulingTests(unittest.TestCase):
    def test_diagnostic_redaction_precedes_message_truncation(self):
        secret = 'private-value-' * 60
        engine = SimpleNamespace(paused=False, secrets=[secret], identity='anonymous', action_id='task',
                                 phase='execution', run={'diagnostics':[]}, event=lambda *args: None)
        BlackBoxTools.diagnostic(engine, 'console_error', secret + ' extra text')
        self.assertNotIn('private-value-', json.dumps(engine.run))
        self.assertLessEqual(len(engine.run['diagnostics'][0]['message']), 500)
    def test_waiting_control_and_identity_cannot_be_starved_by_api_choices(self):
        queue = [{'id': str(index), 'kind': 'api', 'identity': 'anonymous', 'priority': 4,
                  'enqueued_step': 0, 'selected_count': 0, 'status': 'unexplored'} for index in range(20)]
        queue.extend([{'id': 'control', 'kind': 'control', 'identity': 'anonymous', 'priority': 6,
                       'enqueued_step': 1, 'selected_count': 0, 'status': 'unexplored'},
                      {'id': 'owner', 'kind': 'api', 'identity': 'owner', 'priority': 4,
                       'enqueued_step': 1, 'selected_count': 0, 'status': 'unexplored'}])
        chosen = []
        for _ in range(3):
            candidates, reason = shortlist([item for item in queue if item['status'] == 'unexplored'], queue)
            # Even a chooser which always selects the first API when available must rotate.
            selected = next((item for item in candidates if item['kind'] == 'api'), candidates[0])
            selected.update(status='tested', selected_count=1)
            chosen.append(selected['id'])
            self.assertTrue(reason)
        self.assertIn('control', chosen)
        self.assertIn('owner', chosen)

    def test_planner_description_resolves_nested_destinations_without_form_values(self):
        settings = {'journeys': [{'id': 'form', 'url': 'https://example.com/form', 'fields': {'#password':'secret'}}], 'access_rules': []}
        candidate = {'id':'visit', 'kind':'visit', 'identity':'anonymous', 'priority':7,
                     'step': {'kind':'visit', 'url':'https://example.com/details'}}
        result = describe(candidate, settings, {'states': []})
        self.assertEqual(result['url'], 'https://example.com/details')
        candidate.update(kind='form', step=None, form_id='form')
        result = describe(candidate, settings, {'states': []})
        self.assertEqual(result['url'], 'https://example.com/form')
        self.assertNotIn('secret', json.dumps(result))

    def test_schema_cases_have_independent_positive_and_rejection_expectations(self):
        cases, notes = generate_cases(specification('http://127.0.0.1:8765'), 'http://127.0.0.1:8765', 2)
        self.assertFalse(notes)
        self.assertEqual({item['test_category'] for item in cases}, {'positive','boundary','negative'})
        for case in cases:
            self.assertEqual(case['method'], 'GET')
            self.assertEqual(case['expected'], [400] if case['test_category'] == 'negative' else [200])
        bounds = {parse_qs(urlsplit(item['url']).query)['limit'][0] for item in cases if item['test_category']=='boundary'}
        self.assertEqual(bounds, {'1','3'})
        unknown, _ = generate_cases(specification('http://127.0.0.1:8765', False), 'http://127.0.0.1:8765', 1)
        self.assertTrue(any(item['test_category']=='negative' and item['expected'] is None for item in unknown))


class DiagnosticFixture(fixtures.Fixture):
    def do_GET(self):
        if urlsplit(self.path).path == '/':
            self.respond(200, b'''<html><head><title>Diagnostics fixture</title></head><body>
            <button id="load" onclick="console.error('fixture-secret');setTimeout(()=>{document.querySelector('#result').textContent='Loaded'},250);fetch('/api/failure');setTimeout(()=>{throw Error('fixture-secret')},50)">Show results</button>
            <div id="result">Waiting</div></body></html>''', {'Content-Type': 'text/html'})
        elif urlsplit(self.path).path == '/api/failure':
            self.respond(500, b'{"error":"test failure"}', {})
        else:
            super().do_GET()


class EnhancementWorkflowTests(unittest.TestCase):
    setUp = fixtures.WorkflowTests.setUp
    tearDown = fixtures.WorkflowTests.tearDown
    start = fixtures.WorkflowTests.start
    finish = fixtures.WorkflowTests.finish
    payload = fixtures.WorkflowTests.payload

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), DiagnosticFixture)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_browser_waits_for_outcome_and_retains_redacted_action_diagnostics(self):
        run = self.finish(self.start(self.payload(assessment_type='browser', api_cases=[],
            headers={'X-Test':'fixture-secret'}, max_actions=10, max_requests=50,
            journeys=[{'id':'read-result','url':self.base+'/', 'fields':{}, 'submit':'#load',
                       'expected_selector':'#result','expected_text':'Loaded'}])), timeout=60)
        self.assertEqual(run['status'], 'completed', run['events'][-5:])
        assertion = next(item for item in run['discovery_data']['assertions'] if item['source']=='explicit form journey rule')
        self.assertEqual(assertion['status'], 'passed')
        self.assertTrue(assertion['diagnostic_ids'])
        self.assertTrue({'javascript_error','console_error','http_error_response'}.issubset({item['kind'] for item in run['diagnostics']}))
        self.assertNotIn('fixture-secret', json.dumps(run))
        self.assertLessEqual(len(run['diagnostics']), 200)
        self.assertTrue(all(item['action_id'] for item in run['diagnostics']))
        decisions = run['ai']['decisions']
        self.assertTrue(all(item['url'] for item in decisions[0]['shortlist']))

    def test_generated_negative_acceptance_fails_and_missing_contract_is_inconclusive(self):
        for rejection in [True, False]:
            with self.subTest(rejection_contract=rejection):
                body = self.payload(assessment_type='api', api_cases=[], openapi=specification(self.base, rejection),
                    generated_examples=1, max_actions=16, max_requests=50, replay_attempts=1)
                run = self.finish(self.start(body), timeout=60)
                self.assertEqual(run['status'], 'completed', run['events'][-5:])
                negative = [item for item in run['api_results'] if item.get('test_category') == 'negative']
                self.assertTrue(negative, run['api_results'])
                self.assertTrue(all(item['outcome'] == ('failed' if rejection else 'inconclusive') for item in negative))
                if rejection:
                    self.assertTrue(any(item.get('reproducibility')=='reproduced' for item in run['discovery_data']['assertions']))
                else:
                    self.assertFalse(any(item['failed'] for item in run['discovery_data']['operations']))
                    self.assertTrue(all(item['passed'] is None for item in negative))
                    self.assertIn('INCONCLUSIVE', report_html(run))

    def test_authentication_rejection_does_not_claim_input_validation_passed(self):
        spec = specification(self.base)
        spec['paths']['/private'] = spec['paths'].pop('/api/items')
        run = self.finish(self.start(self.payload(assessment_type='api', api_cases=[], openapi=spec,
            generated_examples=1, max_actions=12, max_requests=30)), timeout=60)
        self.assertEqual(run['status'], 'completed', run['events'][-5:])
        self.assertTrue(run['api_results'])
        generated = [item for item in run['api_results'] if item.get('test_category') in {'positive','boundary','negative'}]
        self.assertTrue(generated)
        self.assertTrue(all(item['status'] == 401 and item['outcome'] == 'inconclusive' for item in generated))
        self.assertFalse(any(item['outcome'] == 'passed' for item in run['api_results']))
        self.assertFalse(any(item['failed'] for item in run['discovery_data']['operations']))


if __name__ == '__main__':
    unittest.main()
