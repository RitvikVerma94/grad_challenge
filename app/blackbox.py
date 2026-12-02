"""Direct browser discovery, identity isolation and bounded network evidence."""
import asyncio
import json
import re
import time

from app import storage
from app.contracts import canonical_origin
from app.core import redact
from app.discovery import BudgetReached, stable_id, value_shape
from app.mcp_tools import AssessmentError
from app.playwright_tools import PlaywrightTools

# Fixed DOM inspection code. The model never supplies JavaScript or selectors.
DOM_CONTROLS = r'''() => {
 const visible=e=>!!(e.getClientRects().length)&&getComputedStyle(e).visibility!=='hidden';
 const selector=e=>{if(e.id)return '[id="'+CSS.escape(e.id)+'"]';let p=[];
   while(e&&e.tagName!=='HTML'){let n=1,s=e;while((s=s.previousElementSibling))if(s.tagName===e.tagName)n++;
   p.unshift(e.tagName.toLowerCase()+':nth-of-type('+n+')');e=e.parentElement;}return p.join(' > ')};
 return Array.from(document.querySelectorAll('a[href],button,input,select,textarea,[role="button"],[role="menuitem"],[role="tab"],summary'))
 .filter(visible).slice(0,100).map(e=>({selector:selector(e),tag:e.tagName.toLowerCase(),
 role:e.getAttribute('role')||'',type:e.type||'',name:(e.getAttribute('aria-label')||e.labels?.[0]?.innerText||e.innerText||e.name||'').trim().slice(0,120),
 url:e.href||'',disabled:!!e.disabled,form:!!e.closest('form'),
 expanded:e.getAttribute('aria-expanded'),selected:e.getAttribute('aria-selected'),checked:!!e.checked,
 options:e.tagName==='SELECT'?Array.from(e.options).slice(0,10).map(o=>({value:o.value,label:o.text,selected:o.selected})):[]}));
}'''


class BlackBoxTools(PlaywrightTools):
    def __init__(self, run, headers, secrets, event, private, policy, records):
        super().__init__(run, headers, secrets, event)
        self.private, self.policy, self.records = private, policy, records
        self.identities = {'anonymous': {'id':'anonymous','headers':{},'fields':{}}}
        self.identities.update({i['id']:i for i in private.get('identities',[])})
        if headers:
            self.identities['configured'] = {'id':'configured','headers':headers,'fields':{},'credential_origins':[self.auth_origin]}
        self.identity = 'anonymous'
        self.action_id = None
        self.phase = 'baseline'
        self.journey = []
        self.active_form = None
        self.trace_active = False
        self.trace_meta = {}
        self.resource_values = {}
        self.pending_cleanup = set()
        self.network = []
        self.budget_error = None
        self.cleanup_permission = None

    def credential_origins(self):
        config = self.identities[self.identity]
        return config.get('credential_origins') or [canonical_origin(self.run['target'])]

    async def check_url(self, url):
        self.policy.check(url=url)
        return await super().check_url(url)

    def count_request(self):
        self.policy.check(request=True)

    def request_headers(self, url):
        values = dict(self.identities[self.identity].get('headers',{}))
        # Credentials are never forwarded to a supplementary origin.
        if canonical_origin(url) not in self.credential_origins():
            values = {}
        return {**values,'X-VAPT-Assessment':self.run['id']}

    async def start(self):
        await super().start()
        await self.start_trace()

    async def start_trace(self):
        if self.context and self.run['discovery_settings']['traces']:
            await self.context.tracing.start(screenshots=True,snapshots=True,sources=False)
            self.trace_active = True
            self.trace_meta = {'identity':self.identity,'action_id':self.action_id,'phase':self.phase}

    async def stop_trace(self):
        if not self.trace_active or not self.context:
            return
        self.trace_active = False
        folder = storage.DATA/self.run['id']/'evidence'
        folder.mkdir(parents=True,exist_ok=True)
        name = f'trace-{len(self.run["artifacts"])+1}.zip'
        await self.context.tracing.stop(path=str(folder/name))
        self.run['artifacts'].append({'name':name,'kind':'trace',**self.trace_meta})

    async def fresh_session(self, identity):
        if identity not in self.identities:
            raise AssessmentError('Unknown identity.')
        self.paused = True
        await self.stop_trace()
        if self.context:
            await self.context.close()
        self.identity = identity
        self.context = self.page = None
        if self.browser:
            self.context = await self.browser.new_context(proxy=self.proxy,service_workers='block',accept_downloads=False)
            await self.context.route_web_socket('**/*',lambda ws:ws.close())
            await self.context.route('**/*',self.route)
            self.page = await self.context.new_page()
            self.page.set_default_timeout(7000)
            self.page.on('dialog',lambda dialog:dialog.dismiss())
            await self.start_trace()
        self.paused = False
        config = self.identities[identity]
        if config.get('login_url'):
            if not self.page:
                raise AssessmentError('The browser session is not ready for login.')
            self.phase = 'login'
            await self.page.goto(await self.check_url(config['login_url']),wait_until='domcontentloaded')
            for selector,value in config['fields'].items():
                if await self.page.locator(selector).get_attribute('type')=='password' and value not in self.secrets:
                    self.secrets.append(value)
                await self.page.locator(selector).fill(value)
            await self.page.locator(config['submit']).click()
            await self.page.locator(config['success_selector']).wait_for(state='visible',timeout=10000)
            self.event('identity',f'Login verified for {identity}.')
        self.phase = 'restore'
        self.journey = []

    def write_allowed(self, method, url):
        permissions = []
        if self.phase == 'login':
            permissions = self.identities[self.identity].get('login_requests',[])
        elif self.active_form:
            permissions = self.active_form['writes']
        return any(p['method']==method and p['url']==url for p in permissions)

    async def route(self, route):
        request = route.request
        if self.paused:
            await route.abort()
            return
        response = None
        isolated = None
        try:
            url = await self.check_url(request.url)
            if request.method not in {'GET','HEAD','OPTIONS'} and not self.write_allowed(request.method,url):
                raise AssessmentError('Undeclared browser write blocked. Configure an approved disposable-data journey.')
            self.count_request()
            action_id, phase, identity = self.action_id, self.phase, self.identity
            # Do not propagate browser-supplied credentials across declared origins.
            headers = {k:v for k,v in request.headers.items() if k.lower() not in {'authorization','cookie','x-vapt-assessment'}}
            if canonical_origin(url) in self.credential_origins():
                headers.update({k:v for k,v in request.headers.items() if k.lower() in {'authorization','cookie'}})
            headers.update(self.request_headers(url))
            if request.method not in {'GET','HEAD','OPTIONS'} and self.active_form:
                self.pending_cleanup.add(self.active_form['id'])
            if canonical_origin(url) not in self.credential_origins():
                isolated = await self.pw.request.new_context(proxy=self.proxy,timeout=15000)
                response = await isolated.fetch(url,method=request.method,data=request.post_data_buffer,
                                                headers=headers,max_redirects=0)
            else:
                response = await route.fetch(headers=headers,max_redirects=0,timeout=15000)
            self.record_request(url,request.method,response.status)
            content_type = response.headers.get('content-type','')
            if self.active_form and self.active_form.get('capture_url')==url and request.method not in {'GET','HEAD','OPTIONS'}:
                try:
                    payload = await response.json()
                    resource_id = payload.get('id') if isinstance(payload,dict) else None
                    if isinstance(resource_id,(str,int)) and re.fullmatch(r'[a-zA-Z0-9_-]{1,80}',str(resource_id)):
                        self.resource_values[self.active_form['id']] = str(resource_id)
                        self.records.upsert('resources',self.active_form['id'],owner=identity,resource_id=str(resource_id),cleanup='pending')
                except (ValueError,TypeError):
                    pass
            if request.resource_type in {'xhr','fetch'} or 'json' in content_type:
                operation = self.records.inventory(identity,request.method,url,response.status,content_type,action_id,phase)
                if 'json' in content_type and response.headers.get('content-length','').isdigit() and int(response.headers['content-length'])<=65536:
                    try:
                        operation['observed_response_shape'] = redact(value_shape(await response.json()),self.secrets)
                        operation['shape_source'] = 'bounded observed example, not an authoritative response schema'
                    except (ValueError,TypeError):
                        pass
                self.network.append({'operation_id':operation['id'],'url':url,'method':request.method,
                                     'status':response.status,'identity':identity,'action_id':action_id,'phase':phase})
            if response.status in {301,302,303,307,308}:
                raise AssessmentError('Redirect blocked; visit the scoped destination explicitly.')
            await route.fulfill(response=response)
        except Exception as exc:
            if isinstance(exc,BudgetReached):
                self.budget_error = str(exc)
            self.run['coverage']['blocked_requests'].append(redact({'url':request.url,
                'reason':str(exc) if isinstance(exc,AssessmentError) else 'Browser request failed.'},self.secrets))
            await route.abort()
        finally:
            # Browser-context responses are released when that context closes.
            # Disposing them from an in-flight route can race cancellation.
            if isolated is not None:
                await isolated.dispose()

    async def inspect(self):
        if not self.page:
            return None
        controls = await self.page.evaluate(DOM_CONTROLS)
        text = (await self.page.locator('body').inner_text())[:4000]
        text = re.sub(r'\b\d{2}:\d{2}(?::\d{2})?\b','<time>',text)
        safe = redact({'url':self.page.url,'title':(await self.page.title())[:200],
                       'text':text,'controls':controls},self.secrets)
        fingerprint = stable_id(self.identity,safe)
        return {'id':fingerprint,'identity':self.identity,**safe,'journey':list(self.journey)}

    async def perform_step(self, step):
        self.paused = False
        if step['kind']=='visit':
            await self.page.goto(await self.check_url(step['url']),wait_until='domcontentloaded',timeout=15000)
        elif step['kind']=='click':
            await self.page.locator(step['selector']).click(timeout=7000)
        elif step['kind']=='select':
            await self.page.locator(step['selector']).select_option(step['value'])
        elif step['kind']=='fill':
            await self.page.locator(step['selector']).fill(step['value'])
        else:
            raise AssessmentError('Unsupported structured journey step.')
        await self.page.wait_for_timeout(300)
        if self.budget_error:
            raise BudgetReached(self.budget_error)

    async def restore(self, identity, steps):
        await self.fresh_session(identity)
        self.phase = 'restore'
        for step in steps:
            await self.perform_step(step)
        self.journey = list(steps)

    async def fetch(self, url, method='GET', body=None, expected=None, source='observed', schema=None, case_id=None, response_schemas=None, max_ms=None):
        url = await self.check_url(url)
        if method not in {'GET','HEAD','OPTIONS'}:
            permission = self.cleanup_permission
            if not (self.policy.cleaning and permission and permission['method']==method and permission['url']==url):
                raise AssessmentError('API write blocked outside an exact approved cleanup step.')
        self.count_request()
        if self.context is None:
            raise AssessmentError('The browser session is not ready for API execution.')
        client = self.context.request
        isolated = None
        if canonical_origin(url) not in self.credential_origins():
            isolated = await self.pw.request.new_context(proxy=self.proxy,timeout=15000)
            client = isolated
        started = time.perf_counter()
        response = None
        try:
            response = await client.fetch(url,method=method,data=body,headers=self.request_headers(url),max_redirects=0,timeout=15000)
            elapsed = round((time.perf_counter()-started)*1000,1)
            payload = await response.body()
            parsed = None
            try:
                parsed = json.loads(payload) if len(payload)<=1000000 else None
            except (ValueError,UnicodeError):
                pass
            self.record_request(url,method,response.status)
            operation = self.records.inventory(self.identity,method,url,response.status,response.headers.get('content-type',''),self.action_id,self.phase)
            checks = []
            if expected is not None:
                checks.append({'check':'HTTP status','expected':expected,'actual':response.status,'passed':response.status in expected,'source':source})
            else:
                checks.append({'check':'Response observed','actual':response.status,'passed':True,'source':'inferred smoke observation; no business assertion'})
            if response_schemas:
                schema = response_schemas.get(str(response.status)) or response_schemas.get(f'{response.status//100}XX') or response_schemas.get('default')
            if schema:
                from jsonschema import validators
                from referencing import Registry
                from app.playwright_tools import deny_remote_schema
                errors = list(validators.validator_for(schema)(schema,registry=Registry(retrieve=deny_remote_schema)).iter_errors(parsed))
                checks.append({'check':'JSON response schema','passed':not errors,'source':source,
                               'details':[e.message[:200] for e in errors[:5]]})
            if max_ms:
                checks.append({'check':'Response time','passed':elapsed<=max_ms,'expected_ms':max_ms,'actual_ms':elapsed,'source':source})
            result = redact({'case_id':case_id or operation['id'],'variant':self.identity,'url':url,'method':method,
                'status':response.status,'duration_ms':elapsed,'max_ms':max_ms,
                'passed':all(c['passed'] for c in checks),'checks':checks,'response_headers':response.headers,
                'body_preview':(json.dumps(parsed) if parsed is not None else payload[:4000].decode('utf-8',errors='replace'))[:4000],
                'body_bytes':len(payload),'preview_truncated':len(payload)>4000,'source':'Playwright APIRequestContext',
                'expectation_source':source,'operation_id':operation['id'],'action_id':self.action_id,'response_schema':schema},self.secrets)
            self.run['api_results'].append(result)
            operation.update(tested=True,unexplored=False,failed=operation['failed'] or not result['passed'])
            return result
        finally:
            if response is not None:
                await response.dispose()
            if isolated is not None:
                await isolated.dispose()

    async def close(self):
        try:
            await self.stop_trace()
        finally:
            await super().close()
