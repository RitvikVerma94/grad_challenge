"""Real browser tests for automatic discovery, identities, replay and cleanup.

The local proxy records traffic; ZAP and OCI are controlled test doubles here.
"""
import json
import asyncio
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import demo_app
from app import storage
from app.contracts import AssessmentRequest, validate_request
from app.discovery import Policy, BudgetReached
from app.verification import verify_and_minimise, replay_outcome
import test_workflow as legacy
Fixture = legacy.Fixture

class RichFixture(Fixture):
    user = demo_app.Handler.user
    do_GET = demo_app.Handler.do_GET
    do_POST = demo_app.Handler.do_POST
    do_DELETE = demo_app.Handler.do_DELETE

    def respond(self,status,value,kind='application/json',headers=None):
        self.records.append({'requestHeader':self.requestline+'\r\n'+str(self.headers),
                             'responseHeader':f'HTTP/1.1 {status} Test\r\nContent-Type: {kind}\r\n'})
        return demo_app.Handler.respond(self,status,value,kind,headers)


class DiscoveryTests(unittest.TestCase):
    setUp = legacy.WorkflowTests.setUp
    tearDown = legacy.WorkflowTests.tearDown
    start = legacy.WorkflowTests.start
    finish = legacy.WorkflowTests.finish

    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(('127.0.0.1',0),RichFixture)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
        cls.base=f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def payload(self,**changes):
        from uuid import uuid4
        demo_app.reset()
        body={'request_id':str(uuid4()),'target':self.base+'/', 'cloud_consent':True,
              'authorized':True,'headed':False,'zap_key':'fake-mcp-key',
              'max_actions':24,'max_requests':140,'timeout_seconds':180,'max_states':15,'max_depth':4}
        body.update(changes)
        return body

    def identity(self,name):
        return {'id':{'alice':'owner','bob':'other'}[name],'role':'user','login_url':self.base+'/login',
                'fields':{'#username':name,'#password':name+'-demo'},'submit':'#sign-in',
                'success_selector':'#signed-in','login_requests':[{'method':'POST','url':self.base+'/api/login'}]}

    def journey(self):
        return {'id':'create-note','identity':'owner','url':self.base+'/notes',
            'fields':{'#note-extra':'unnecessary local field','#note-title':'Disposable assessment item'},'submit':'#save-note',
            'writes':[{'method':'POST','url':self.base+'/api/notes'}],
            'expected_selector':'#save-result','expected_text':'Disposable assessment item',
            'disposable_data':True,'capture_url':self.base+'/api/notes',
            'cleanup':[{'id':'remove-note','url':self.base+'/api/notes/{resource_id}','method':'DELETE','expected_status':200}]}

    def test_base_url_discovers_controls_and_network_apis_without_cases(self):
        run=self.finish(self.start(self.payload(traces=True,screenshots=True)),timeout=220)
        self.assertEqual(run['status'],'completed',run['events'][-5:])
        data=run['discovery_data']
        self.assertGreater(len(data['states']),1)
        self.assertTrue(any(o['path'].endswith('/api/catalog') for o in data['operations']))
        self.assertTrue(any(q['kind']=='control' and q['status']=='tested' for q in data['queue']))
        self.assertTrue(any(q['status']=='blocked' for q in data['queue']))
        self.assertTrue(any(a['kind']=='trace' for a in run['artifacts']))
        self.assertTrue(any(a['kind']=='screenshot' for a in run['artifacts']))
        self.assertTrue(any(r['expectation_source'].startswith('observed') for r in run['api_results']))
        self.assertIn('closed',run['cleanup'])
        with storage.connection() as db:
            self.assertGreater(db.execute('SELECT COUNT(*) FROM discovery_records WHERE assessment_id=?',(run['id'],)).fetchone()[0],0)
        trace=next(a for a in run['artifacts'] if a['kind']=='trace')
        response=self.client.get(f"/assessments/{run['id']}/evidence/{trace['name']}")
        self.assertEqual(response.status_code,200)
        self.assertTrue(response.content.startswith(b'PK'))

    def test_browser_assessment_observes_traffic_without_standalone_api_tests(self):
        run = self.finish(self.start(self.payload(assessment_type='browser', max_actions=8, max_requests=60)), timeout=60)
        self.assertEqual(run['status'], 'completed', run['events'])
        self.assertTrue(run['discovery_data']['states'])
        self.assertTrue(run['discovery_data']['operations'])
        self.assertFalse(run['api_results'])
        self.assertTrue(all(item['kind'] in {'visit','control','form'} for item in run['discovery_data']['queue']))

    def test_api_assessment_uses_http_without_browser_launch_or_dom_discovery(self):
        body = self.payload(assessment_type='api', max_actions=8, max_requests=40, replay_attempts=1,
            api_cases=[{'id':'catalog','url':self.base+'/api/catalog?page=1','expected_status':201}])
        # A browser launch here is a regression even if the API check eventually completes.
        with patch('playwright.async_api._generated.BrowserType.launch', side_effect=AssertionError('API assessment launched a browser')):
            run = self.finish(self.start(body), timeout=60)
        self.assertEqual(run['status'], 'completed', run['events'])
        self.assertTrue(run['api_results'])
        self.assertFalse(run['coverage']['visits'])
        self.assertFalse(run['discovery_data']['states'])
        self.assertFalse(run['artifacts'])
        self.assertTrue(all(item['kind'] in {'declared_api','generated_api','api','access'} for item in run['discovery_data']['queue']))
        self.assertIn('no browser', run['tools']['Playwright'])
        self.assertTrue(any(item.get('reproducibility') == 'reproduced' for item in run['discovery_data']['assertions']))
        self.assertIn('closed', run['cleanup'])

    def test_assessment_type_rejects_incompatible_workflows(self):
        variants = [
            self.payload(assessment_type='browser', api_cases=[{'id':'catalog','url':self.base+'/api/catalog'}]),
            self.payload(assessment_type='api', journeys=[self.journey()], identities=[self.identity('alice')], allow_writes=True),
            self.payload(assessment_type='api', identities=[self.identity('alice')]),
            self.payload(assessment_type='api', screenshots=True),
        ]
        for body in variants:
            with self.subTest(body_type=body['assessment_type']):
                self.assertEqual(self.client.post('/assessments', json=body).status_code, 400)

    def test_role_comparison_reproduces_and_form_failure_is_minimised_and_cleaned(self):
        body=self.payload(identities=[self.identity('alice'),self.identity('bob')],allow_writes=True,
            journeys=[self.journey()],access_rules=[{'id':'note-owner','url':self.base+'/api/notes/1',
            'owner':'owner','allowed':['owner'],'denied':['other','anonymous']}],
            max_actions=50,max_requests=180,replay_attempts=2,minimisation_attempts=3,traces=True)
        run=self.finish(self.start(body),timeout=220)
        self.assertEqual(run['status'],'completed',run['events'][-8:])
        assertions=run['discovery_data']['assertions']
        self.assertTrue(assertions,run['events'])
        role=next(a for a in assertions if a['source']=='explicit role/ownership rule' and a['status']=='failed')
        self.assertEqual(role['reproducibility'],'reproduced',run['discovery_data']['replays'])
        form=next(a for a in assertions if a['source']=='explicit form journey rule')
        self.assertEqual(form['reproducibility'],'reproduced')
        self.assertLess(len(form['minimised_steps']),len(form['steps']))
        self.assertEqual(set(demo_app.NOTES),{1,2},run['discovery_data']['resources'])
        serialized=json.dumps(run)
        self.assertNotIn('alice-demo',serialized)
        self.assertNotIn('bob-demo',serialized)
        self.assertTrue(all(x.get('cleanup')=='completed' for x in run['discovery_data']['resources']))

    def test_supported_schema_uses_schemathesis_without_transport_bypass(self):
        spec=demo_app.specification(self.base)
        run=self.finish(self.start(self.payload(openapi=spec,generated_examples=1,max_actions=30)),timeout=220)
        self.assertEqual(run['status'],'completed',run['events'][-5:])
        adapter=next(x for x in run['discovery_data']['adapters'] if x['id']=='schemathesis')
        self.assertGreater(adapter.get('generated',0),0,adapter)
        self.assertTrue(any('Schemathesis' in r['expectation_source'] for r in run['api_results']))
        self.assertTrue(any(a['source'].startswith('OpenAPI') for a in run['discovery_data']['assertions']))

    def test_write_journeys_need_cleanup_and_login_scope_is_checked(self):
        from pydantic import ValidationError
        body=self.payload(identities=[self.identity('alice')],journeys=[self.journey()],allow_writes=False)
        self.assertEqual(self.client.post('/assessments',json=body).status_code,400)
        body=self.payload(identities=[{**self.identity('alice'),'login_url':'http://127.0.0.1:9/login'}])
        self.assertEqual(self.client.post('/assessments',json=body).status_code,400)
        body=self.payload(max_actions=3)
        run=self.finish(self.start(body),timeout=45)
        self.assertTrue(all(a['status']=='blocked' for a in run['discovery_data']['adapters']))

    def test_cancel_after_creation_cleans_resource_and_closes_browser(self):
        from app.workflow import AssessmentWorkflow
        created=threading.Event()
        original=AssessmentWorkflow.form
        async def pause_after_creation(workflow,config,steps=None):
            result=await original(workflow,config,steps)
            created.set()
            await asyncio.Event().wait()
            return result
        with patch.object(AssessmentWorkflow,'form',pause_after_creation):
            ident=self.start(self.payload(identities=[self.identity('alice')],allow_writes=True,
                                          journeys=[self.journey()],max_actions=8))
            self.assertTrue(created.wait(30))
            self.assertGreater(len(demo_app.NOTES),2)
            self.client.post(f'/assessments/{ident}/cancel')
            run=self.finish(ident,timeout=40)
        self.assertEqual(run['status'],'cancelled',run['events'][-4:])
        self.assertEqual(set(demo_app.NOTES),{1,2})
        self.assertIn('closed',run['cleanup'])

    def test_oci_planner_can_only_choose_supplied_candidates(self):
        from app.workflow import Choice
        calls=[]
        class Model:
            def with_structured_output(self,schema):
                return self
            async def ainvoke(self,messages):
                prompt=json.loads(messages[-1][1])
                candidates=prompt['candidates']
                calls.append(candidates)
                return Choice(candidate_id=candidates[-1]['id'],reason='Cover another supplied candidate.')
        class Client:
            base_client=type('Base',(),{'session':type('Session',(),{'close':lambda self:None})()})()
        with patch('app.worker.create_model',return_value=(Model(),Client(),'fixture-model')):
            run=self.finish(self.start(self.payload(max_actions=4)),timeout=50)
        self.assertEqual(run['status'],'completed',run['events'][-5:])
        self.assertTrue(calls)
        valid={c['id'] for batch in calls for c in batch}
        self.assertTrue(all(d['candidate_id'] in valid for d in run['ai']['decisions']))
        self.assertNotIn('fake-mcp-key',json.dumps(calls))

    def test_supplementary_origin_does_not_receive_identity_cookies(self):
        from app.blackbox import BlackBoxTools
        from app.discovery import DiscoveryStore
        secondary=ThreadingHTTPServer(('127.0.0.1',0),RichFixture)
        thread=threading.Thread(target=secondary.serve_forever,daemon=True)
        thread.start()
        self.server.allowed_ports={self.server.server_port,secondary.server_port}
        other=f'http://127.0.0.1:{secondary.server_port}'
        async def check():
            body=self.payload()
            run={'id':body['request_id'],'target':self.base+'/','api_cases':[],
                 'allowed_origins':[self.base,other],'allowed_buttons':[],'kind':'combined','headed':False,
                 'limits':{'actions':10,'requests':30,'seconds':60},'screenshots':False,'artifacts':[],'tools':{},
                 'coverage':{'requests':[],'visits':[],'blocked_requests':[]},'api_results':[],
                 'discovery_settings':{'excluded_paths':[],'traces':False},
                 'discovery_data':{'operations':[],'resources':[]}}
            engine=BlackBoxTools(run,{},['alice-demo'],lambda *args:None,{'identities':[self.identity('alice')]},
                                 Policy(run),DiscoveryStore(run,[],lambda *args:None))
            try:
                await engine.start()
                await engine.fresh_session('owner')
                primary=await engine.fetch(self.base+'/api/me')
                self.assertEqual(primary['status'],200)
                # Cookies are not port-scoped. Reusing the browser request context
                # here would authenticate at the supplementary origin too.
                result=await engine.fetch(other+'/api/me')
                self.assertEqual(result['status'],401)
            finally:
                await engine.close()
        try:
            asyncio.run(check())
        finally:
            secondary.shutdown()
            secondary.server_close()
            thread.join()
            self.server.allowed_ports={self.server.server_port}


class VerificationTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_different_assertion_failure_does_not_verify_the_original(self):
        original={'checks':[{'check':'HTTP status','passed':False},{'check':'JSON response schema','passed':True}]}
        changed={'checks':[{'check':'HTTP status','passed':True},{'check':'JSON response schema','passed':False}]}
        self.assertEqual(replay_outcome(original,changed),'passed')
        self.assertEqual(replay_outcome(original,{'checks':[]}),'inconclusive')
    async def test_mixed_replay_outcomes_are_intermittent_and_missing_prerequisite_is_inconclusive(self):
        from types import SimpleNamespace
        from app.discovery import DiscoveryStore
        run={'discovery_settings':{'replay_attempts':2,'minimisation_attempts':2,'excluded_paths':[]},
             'limits':{'actions':20,'requests':30,'seconds':60},
             'discovery_data':{'assertions':[{'id':'mixed'},{'id':'missing'}],'replays':[],'operations':[]}}
        records=DiscoveryStore(run,[],lambda *args:None)
        async def stop_trace(): pass
        engine=SimpleNamespace(run=run,policy=Policy(run),records=records,stop_trace=stop_trace,event=lambda *args:None)
        results={'mixed':iter(['failed','passed']),'missing':iter(['inconclusive','inconclusive'])}
        async def attempt(failure,steps): return next(results[failure['id']])
        await verify_and_minimise(engine,[{'id':'mixed','steps':[]},{'id':'missing','steps':[]}],attempt)
        self.assertEqual(run['discovery_data']['assertions'][0]['reproducibility'],'intermittent')
        self.assertEqual(run['discovery_data']['assertions'][1]['reproducibility'],'inconclusive')
        self.assertFalse(any(r['kind']=='minimisation' for r in run['discovery_data']['replays']))

    async def test_request_budget_and_exclusions_also_apply_during_replay_and_cleanup_is_bounded(self):
        run={'limits':{'actions':3,'requests':1,'seconds':60},'discovery_settings':{'excluded_paths':['/logout']}}
        policy=Policy(run)
        policy.check(request=True)
        with self.assertRaises(BudgetReached): policy.check(request=True)
        policy.cleaning=True
        for _ in range(10): policy.check(request=True)
        with self.assertRaises(BudgetReached): policy.check(request=True)
        from app.mcp_tools import AssessmentError
        with self.assertRaises(AssessmentError): policy.check(url='http://localhost/logout')


if __name__=='__main__':
    unittest.main()
