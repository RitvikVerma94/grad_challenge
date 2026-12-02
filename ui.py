"""Oracle-inspired assessment workspace. Execution stays in the backend."""
import json
import os
from urllib.parse import urljoin
from uuid import uuid4

import httpx
import streamlit as st
import yaml

API = os.getenv('VAPT_API_URL', 'http://127.0.0.1:8001')
st.set_page_config(page_title='Application Assurance', page_icon='🛡', layout='wide')
st.markdown('''<style>
[data-testid="stAppViewContainer"]{background:#f7f5f2}
[data-testid="stSidebar"]{background:#312d2a;color:#fff}
[data-testid="stSidebar"] p,[data-testid="stSidebar"] label,[data-testid="stSidebar"] h3{color:#eee7df}
[data-testid="stSidebar"] [data-testid="stRadio"] label{padding:9px 0}
.block-container{padding-top:4.5rem;max-width:1450px}
h1,h2,h3{font-weight:500!important;letter-spacing:-.6px}
[data-testid="stMetric"]{background:white;border:1px solid #e6e0d9;border-top:3px solid #c74634;padding:18px 22px;border-radius:5px}
[data-testid="stMetricLabel"]{color:#6c625b}
[data-testid="stMetricValue"]{font-size:2rem}
.stButton>button[kind="primary"],.stFormSubmitButton>button[kind="primary"]{background:#c74634;border:0}
[data-testid="stTabs"]{margin-top:20px}
.hero{background:#eae4dc;border-left:5px solid #c74634;padding:26px 32px;margin:12px 0 28px;border-radius:3px}
.hero .eyebrow{font-size:11px;letter-spacing:2px;color:#74675c;font-weight:700}
.hero h1{font-size:38px;margin:5px 0 9px;color:#312d2a}
.hero p{color:#635950;margin:0;font-size:15px}
.wordmark{color:#ef6c5b;font-size:27px;letter-spacing:4px;font-weight:500;margin:8px 0 0}
.workspace{color:#c5b9ac;font-size:10px;letter-spacing:2px;margin:4px 0 28px}
.topline{font-size:11px;letter-spacing:1.8px;color:#897c70;border-bottom:1px solid #ddd4ca;padding-bottom:15px;margin-bottom:22px}
[data-testid="stExpander"]{background:white;border-color:#e1d9d0}
[data-testid="stForm"]{background:#fff;border:1px solid #e1d9d0}
</style>''', unsafe_allow_html=True)


def request(method, path, quiet=False, **kwargs):
    try:
        with httpx.Client(base_url=API, timeout=12, trust_env=False) as client:
            response = client.request(method, path, **kwargs)
        if response.is_error:
            if not quiet:
                detail = response.json().get('detail', 'Request failed')
                st.error(detail if isinstance(detail, str) else 'Check the assessment inputs.')
            return None
        return response
    except (httpx.HTTPError, ValueError):
        if not quiet:
            st.error('The backend is unavailable. Start it using the command on the Setup page.')
        return None


def navigate(page):
    st.session_state.page_override = page
    st.rerun()


if 'page_override' in st.session_state:
    st.session_state.navigation = st.session_state.pop('page_override')
if 'request_id' not in st.session_state:
    st.session_state.request_id = str(uuid4())

with st.sidebar:
    st.markdown('<div class="wordmark">ORACLE</div><div class="workspace">APPLICATION ASSURANCE</div>', unsafe_allow_html=True)
    page = st.radio('Workspace', ['Overview', 'New assessment', 'Assessment', 'Setup'], key='navigation', label_visibility='collapsed')
    st.divider()
    with st.expander('Local connection'):
        st.text_input('ZAP MCP key', type='password', key='zap_key', help='The MCP key is separate from the ZAP API key. It stays on this machine.')
    st.caption('Internal project · Oracle-inspired interface')
    st.caption('OCI AI · LangChain · Playwright · ZAP')

st.markdown('<div class="topline">OCI / SECURITY & APPLICATION TESTING</div>', unsafe_allow_html=True)


def overview():
    st.markdown('<div class="hero"><div class="eyebrow">ASSESS WITH EVIDENCE</div><h1>Application Assurance</h1><p>Explore applications, test APIs, and follow every agent action in one workspace.</p></div>', unsafe_allow_html=True)
    result = request('GET', '/assessments')
    runs = result.json() if result is not None else []
    a, b, c = st.columns(3)
    a.metric('Recent assessments', len(runs))
    b.metric('Completed', sum(r['status'] == 'completed' for r in runs))
    c.metric('Latest finding instances', runs[0].get('findings', 0) if runs else 0)
    st.write('')
    if st.button('Create an assessment', type='primary'):
        navigate('New assessment')
    st.subheader('Assessment history')
    if not runs:
        st.info('Start with an authorised web application, API, or a combined assessment.')
    for run in runs:
        with st.container(border=True):
            left, middle, right = st.columns([5, 2, 1])
            left.write(run['target'])
            left.caption(run['started_at'])
            middle.write(run['status'].replace('_', ' ').title())
            if right.button('Open', key='open-'+run['id']):
                st.session_state.run_id = run['id']
                navigate('Assessment')


def json_input(text, expected_type, label):
    value = json.loads(text)
    if not isinstance(value, expected_type):
        raise ValueError(f'{label} has the wrong JSON type.')
    return value


def new_assessment():
    st.title('New assessment')
    st.caption('OCI discovery explores the website and tests discovered APIs in one workflow. Start with the base URL; add optional details when needed.')
    identity_count = st.number_input('Additional test identities', min_value=0, max_value=5, value=0)
    with st.form('new_assessment'):
        target = st.text_input('Application / API base URL', 'http://127.0.0.1:8765/')
        goal = st.text_area('Assessment goal', 'Discover reachable application states and API operations, test supported expectations, and report evidence and coverage gaps.', height=80)
        cases = []
        with st.expander('Optional API expectations'):
            method_col, url_col, status_col = st.columns([1, 4, 1])
            method = method_col.selectbox('Method', ['GET', 'HEAD', 'OPTIONS'])
            endpoint = url_col.text_input('Endpoint URL', '')
            expected = status_col.number_input('Expected status', min_value=100, max_value=599, value=200)
            body = st.text_area('JSON request body (optional)', '', height=80)
            requires_auth = st.checkbox('This endpoint requires authentication; also test without credentials.')
            with st.expander('API assertions and additional tests'):
                schema = st.text_area('Expected JSON schema (optional)', '', height=100)
                max_ms = st.number_input('Response-time limit in milliseconds (0 disables)', min_value=0, max_value=120000, value=0)
                additional = st.text_area('Additional API tests (JSON list)', '[]', help='Each entry needs id and url. Optional: method, body, expected_status, json_schema, requires_auth, max_ms.')
                spec_file = st.file_uploader('Import OpenAPI JSON / YAML (optional)', type=['json', 'yaml', 'yml'])
            st.caption('An optional specification expands API coverage with bounded Schemathesis inputs, including supported path/query parameters.')
        identities = []
        for index in range(int(identity_count)):
            with st.expander(f'Test identity {index+1}'):
                identity_id = st.text_input('Identity ID', f'user{index+1}', key=f'ident-{index}')
                role = st.text_input('Role', 'user', key=f'role-{index}')
                login_url = st.text_input('Login page URL (blank for header-only identity)', '', key=f'login-{index}')
                user_selector = st.text_input('Username CSS selector', '#username', key=f'user-sel-{index}')
                username = st.text_input('Username', '', key=f'user-{index}')
                password_selector = st.text_input('Password CSS selector', '#password', key=f'pass-sel-{index}')
                password = st.text_input('Password', type='password', key=f'pass-{index}')
                submit_selector = st.text_input('Login submit CSS selector', '#sign-in', key=f'submit-{index}')
                success_selector = st.text_input('Login success CSS selector', '#signed-in', key=f'success-{index}')
                login_request_url = st.text_input('Exact permitted login POST URL', '', key=f'login-post-{index}')
                identity_token = st.text_input('Identity bearer token (optional)', type='password', key=f'identity-token-{index}')
                credential_origins = st.text_area('Credential destination origins (blank means target origin)', '', key=f'credential-origins-{index}')
                identities.append({'id':identity_id,'role':role,
                    'headers':{'Authorization':'Bearer '+identity_token} if identity_token else {},
                    'credential_origins':[x.strip() for x in credential_origins.splitlines() if x.strip()],
                    'login_url':login_url or None,
                    'fields':{user_selector:username,password_selector:password} if login_url else {},
                    'submit':submit_selector if login_url else '', 'success_selector':success_selector if login_url else '',
                    'login_requests':[{'method':'POST','url':login_request_url}] if login_url else []})
        with st.expander('Form journeys, ownership rules and discovery options'):
            st.caption('Optional structured recipes. See the README for the resettable fixture example. Credentials belong in identity password fields, not journey values.')
            journeys_text = st.text_area('Form journeys (JSON list)', '[]', height=120)
            access_text = st.text_area('Role and ownership rules (JSON list)', '[]', height=120)
            excluded = st.text_area('Excluded path prefixes — one per line', '/logout\n/signout')
            traces = st.checkbox('Retain local Playwright traces. Traces may include credentials, page content and network bodies; no trace is sent to OCI.')
        with st.expander('Scope, credentials, and evidence'):
            origins = st.text_area('Additional allowed origins — one per line', '', help='Exact HTTP(S) origins, including non-default ports. The target origin is included automatically.')
            headers_text = st.text_area('API headers (JSON object)', '{}', help='Values stay local. Do not include Host, Content-Length or proxy headers.')
            bearer = st.text_input('Bearer token (optional)', type='password')
            allow_writes = st.checkbox('Allow configured disposable-data write journeys with executable cleanup.')
            screenshots = st.checkbox('Retain page screenshots locally. Images may contain displayed data and are not redacted.')
            headed = st.checkbox('Show the browser while assessing', value=True)
        with st.expander('Execution limits'):
            c1, c2, c3 = st.columns(3)
            actions = c1.number_input('Maximum actions', min_value=3, max_value=100, value=30)
            requests = c2.number_input('HTTP requests', min_value=5, max_value=500, value=150)
            seconds = c3.number_input('Time limit (seconds)', min_value=30, max_value=600, value=300)
            max_states = st.number_input('Maximum states', min_value=1, max_value=100, value=40)
            max_depth = st.number_input('Maximum journey depth', min_value=1, max_value=20, value=8)
            replays = st.number_input('Verification replays per failed assertion', min_value=0, max_value=3, value=2)
            reductions = st.number_input('Minimisation attempts per failure', min_value=0, max_value=15, value=5)
            generated = st.number_input('Generated examples per schema operation', min_value=0, max_value=5, value=2)
            st.caption('Budgets are shared by discovery, tests and verification. Some capacity is reserved for replay. Up to 10 additional requests and bounded time are reserved for cleanup. Current ZAP correlation caps exploration at 180 requests.')
        authorized = st.checkbox('I am authorised to assess all declared origins and test resources.')
        consent = st.checkbox('Allow selected redacted page, API-response, and scanner observations to be sent to OCI.')
        submitted = st.form_submit_button('Start assessment', type='primary')
    if not submitted:
        return
    try:
        headers = json_input(headers_text, dict, 'Headers')
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items()):
            raise ValueError('Header names and values must be strings.')
        if bearer:
            headers['Authorization'] = 'Bearer '+bearer
        if endpoint.strip():
            cases.append({'id': 'api_1', 'url': endpoint, 'method': method,
                          'body': json.loads(body) if body.strip() else None,
                          'expected_status': expected, 'json_schema': json.loads(schema) if schema.strip() else None,
                          'requires_auth': requires_auth, 'max_ms': max_ms or None})
        cases.extend(json_input(additional, list, 'Additional tests'))
        spec = yaml.safe_load(spec_file.getvalue()) if spec_file else None
        if spec is not None and not isinstance(spec, dict):
            raise ValueError('The OpenAPI document must be an object.')
        if not authorized:
            raise ValueError('Confirm target authorisation before starting.')
        payload = {'request_id': st.session_state.request_id, 'target': target, 'goal': goal,
                   'identities':identities,'journeys':json_input(journeys_text,list,'Journeys'),
                   'access_rules':json_input(access_text,list,'Access rules'),
                   'excluded_paths':[p.strip() for p in excluded.splitlines() if p.strip()],
                   'traces':traces,'max_states':max_states,'max_depth':max_depth,
                   'replay_attempts':replays,'minimisation_attempts':reductions,'generated_examples':generated,
                   'allowed_origins': [s.strip() for s in origins.splitlines() if s.strip()],
                   'api_cases': cases, 'openapi': spec, 'headers': headers,
                   'allow_writes': allow_writes, 'screenshots': screenshots, 'headed': headed,
                   'max_actions': actions, 'max_requests': requests, 'timeout_seconds': seconds,
                   'authorized': True, 'cloud_consent': consent, 'zap_key': st.session_state.get('zap_key', '')}
        result = request('POST', '/assessments', json=payload)
        if result is not None:
            st.session_state.run_id = result.json()['id']
            st.session_state.request_id = str(uuid4())
            navigate('Assessment')
    except (ValueError, yaml.YAMLError) as exc:
        st.error(str(exc))


@st.fragment(run_every='2s')
def assessment():
    run_id = st.session_state.get('run_id')
    if not run_id:
        st.info('Open an assessment from Overview or create a new one.')
        return
    result = request('GET', '/assessments/'+run_id)
    if result is None:
        return
    run = result.json()
    st.title('Assessment workspace')
    st.caption(f"{run['target']} · {run_id}")
    a, b, c, d = st.columns(4)
    a.metric('Status', run['status'].replace('_', ' ').title())
    b.metric('Scanner findings', len(run['findings']))
    results = run.get('api_results', [])
    c.metric('API tests executed', len(results))
    d.metric('Failed API tests', sum(not r['passed'] for r in results))
    workflow_label = 'OCI discovery' if run.get('execution_engine')=='langgraph-oci-discovery' else 'Saved assessment'
    st.caption(f"Phase: {run['phase']} · {workflow_label} · Duration: {run.get('duration_seconds') or 'in progress'} seconds")
    if run['status'] in {'running', 'queued'}:
        if st.button('Stop assessment'):
            request('POST', f'/assessments/{run_id}/cancel')
    elif run['status'] != 'completed':
        st.warning('Assessment incomplete. Review activity, coverage, and retained partial results.')
    activity, apis, findings, evidence, coverage, reports = st.tabs(['Agent & activity', 'API tests', 'Scanner findings', 'Evidence', 'Coverage', 'Reports'])
    with activity:
        ai = run.get('ai', {})
        if ai.get('summary'):
            st.subheader('Agent outcome')
            st.text(ai['summary'])
            st.caption('AI narrative is advisory; the recorded assertions and scanner evidence are authoritative.')
        if ai.get('decisions'):
            st.dataframe(ai['decisions'], hide_index=True, width='stretch')
        st.subheader('Execution timeline')
        if run['events']:
            st.dataframe(run['events'], hide_index=True, width='stretch')
        st.caption('Cleanup: '+run['cleanup'])
        if ai.get('explanations'):
            with st.expander('Earlier-version AI explanations'):
                st.json(ai['explanations'])
    with apis:
        if not results:
            st.info('No API test results in this assessment.')
        for r in results:
            result_label = 'OBSERVED' if r.get('expectation_source')=='observed' else ('PASS' if r['passed'] else 'FAIL')
            with st.expander(f"{result_label} · {r['case_id']} · {r['variant']} · {r['method']} {r['url']}"):
                st.caption(f"HTTP {r['status']} · {r['duration_ms']} ms · {r['body_bytes']} response bytes")
                st.dataframe(r['checks'], hide_index=True, width='stretch')
                st.code(r['body_preview'], language='json')
                st.caption('Preview is redacted and limited to 4,000 characters.')
                with st.expander('Response headers'):
                    st.json(r['response_headers'])
    with findings:
        st.caption('ZAP scanner observations. Findings are not promoted to verified exploits by the model.')
        severities = sorted({str(f['severity']) for f in run['findings']})
        selected = st.multiselect('Severity', severities, default=severities, key='severity-'+run_id)
        for f in run['findings']:
            if str(f['severity']) not in selected:
                continue
            with st.expander(f"{f['severity']} · {f['title']}"):
                st.text(f"{f['method']} {f['url']}\nRule: {f['rule']} · Confidence: {f['confidence']} · {f['status']}")
                st.write('Description')
                st.text(f['description'])
                st.write('Evidence')
                st.code(str(f['evidence']))
                st.write('Remediation')
                st.text(f['remediation'])
    with evidence:
        for artifact in run.get('artifacts', []):
            image = request('GET', f"/assessments/{run_id}/evidence/{artifact['name']}")
            if image is not None:
                if artifact.get('kind')=='trace':
                    st.download_button('Download '+artifact['name'],image.content,artifact['name'],mime='application/zip',key='trace-'+artifact['name'])
                    st.caption('Local trace evidence for '+artifact.get('identity','unknown identity')+'. Open using Playwright Trace Viewer. A trace is evidence, not an executable replay.')
                else:
                    st.image(image.content, caption=artifact['name'])
        with st.expander(f"HTTP header evidence ({len(run['http_evidence'])} entries)"):
            st.json(run['http_evidence'])
    with coverage:
        discovery_data = run.get('discovery_data',{})
        if run.get('discovery'):
            st.subheader('Combined coverage')
            summary = run['coverage'].get('summary',{})
            columns = st.columns(3)
            columns[0].metric('Application states',summary.get('states',0))
            columns[1].metric('Observed operations',summary.get('observed',0))
            columns[2].metric('Tested operations',summary.get('tested',0))
            st.dataframe([{'Coverage dimension':key.title(),'Operations':summary.get(key,0)}
                          for key in ('discovered','observed','tested','verified','failed','blocked','unexplored')],hide_index=True,width='stretch')
            st.caption(run['coverage'].get('stop_reason','Assessment in progress'))
            st.write('API inventory — discovery, execution and verification are independent dimensions')
            operation_columns = ('method','path','discovered','observed','tested','verified','failed','blocked','unexplored')
            st.dataframe([{k:o.get(k) for k in operation_columns} for o in discovery_data.get('operations',[])],hide_index=True,width='stretch')
            with st.expander('Operation samples, shapes and correlations'):
                st.json(discovery_data.get('operations',[]))
            for title,key in [('Application states','states'),('Action edges','edges'),('Discovery queue','queue'),
                              ('Assertions and reduced journeys','assertions'),('Replay attempts','replays'),
                              ('Disposable resources and cleanup','resources'),('Optional adapters','adapters')]:
                with st.expander(title):
                    st.dataframe(discovery_data.get(key,[]),hide_index=True,width='stretch')
        st.write('Declared origins')
        st.write(run.get('allowed_origins', [run['target']]))
        requests = run['coverage'].get('requests', run['coverage'].get('visits', []))
        if requests:
            st.dataframe(requests, hide_index=True, width='stretch')
        blocked = run['coverage'].get('blocked_requests', [])
        if blocked:
            st.warning(f'{len(blocked)} requests were blocked or failed.')
            st.dataframe(blocked, hide_index=True, width='stretch')
        with st.expander('Assessment limitations'):
            for limitation in run['limitations']:
                st.text(limitation)
    with reports:
        if run['status'] in {'running', 'queued'}:
            st.info('Reports will be available after this assessment stops.')
        else:
            st.write('Download this assessment’s results and evidence references.')
            for extension in ['html', 'json']:
                response = request('GET', f'/assessments/{run_id}/report?format={extension}')
                if response is not None:
                    st.download_button('Download '+extension.upper(), response.content,
                                       f'assessment-{run_id}.{extension}',
                                       mime='text/html' if extension=='html' else 'application/json',
                                       key='download-'+extension+'-'+run_id)


def setup():
    st.title('Workspace setup')
    st.write('Run the backend and dashboard, and keep ZAP open. A separate Playwright MCP server is no longer required.')
    st.code('.venv\\Scripts\\python.exe -m uvicorn app.api:app --host 127.0.0.1 --port 8001 --no-access-log', language='bat')
    st.code('.venv\\Scripts\\python.exe -m streamlit run ui.py --server.address 127.0.0.1 --server.port 8501 --server.headless true', language='bat')
    st.write('The included local fixture is optional; use any application you are authorised to assess.')
    st.code('.venv\\Scripts\\python.exe demo_app.py', language='bat')
    st.write('Use your local OCI profile for the discovery agent. Enter the ZAP MCP key under Local connection in the sidebar.')
    st.write('HTTPS traffic through ZAP requires its CA certificate to be trusted. Set NODE_EXTRA_CA_CERTS to the trusted ZAP CA PEM before starting the backend for Playwright API requests. Certificate verification stays enabled.')
    st.caption('Keep credentials, screenshots, response previews, and session state out of Git.')


if page == 'Overview':
    overview()
elif page == 'New assessment':
    new_assessment()
elif page == 'Assessment':
    assessment()
else:
    setup()
