import { useRef, useState, type FormEvent } from 'react';
import { parse } from 'yaml';
import { api } from './api';
import { Check, Field, Notice, Section } from './components';
import ApiExpectations from './ApiExpectations';

const lines = (value: string) => value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
function json(value: string, type: 'object' | 'list', label: string) {
  const parsed = JSON.parse(value);
  if (parsed === null || (type === 'list' ? !Array.isArray(parsed) : typeof parsed !== 'object' || Array.isArray(parsed))) {
    throw new Error(`${label} must be a JSON ${type}.`);
  }
  return parsed;
}

export default function NewAssessment({ title, assessmentType, zapKey, onStarted }: { title: string; assessmentType: 'browser' | 'api' | 'combined'; zapKey: string; onStarted: (id: string) => void }) {
  const browserEnabled = assessmentType !== 'api';
  const apiEnabled = assessmentType !== 'browser';
  const [identityCount, setIdentityCount] = useState(0);
  const [apiCount, setApiCount] = useState(0);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const requestId = useRef(crypto.randomUUID());

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const value = (name: string) => String(data.get(name) ?? '').trim();
    const raw = (name: string) => String(data.get(name) ?? '');
    const number = (name: string) => Number(value(name));
    const checked = (name: string) => data.has(name);
    setError('');
    setBusy(true);
    try {
      const headers = json(value('headers') || '{}', 'object', 'Headers') as Record<string, string>;
      if (!Object.values(headers).every(v => typeof v === 'string')) throw new Error('Header values must be strings.');
      if (raw('bearer')) headers.Authorization = `Bearer ${raw('bearer')}`;
      const cases = Array.from({ length: apiEnabled ? apiCount : 0 }, (_, index) => {
        const key = (field: string) => `api-${index}-${field}`;
        return {
          id: value(key('id')), url: value(key('url')), method: value(key('method')),
          body: value(key('body')) ? JSON.parse(value(key('body'))) : null,
          expected_status: number(key('expected')),
          json_schema: value(key('schema')) ? json(value(key('schema')), 'object', `API ${index + 1} JSON schema`) : null,
          requires_auth: checked(key('requires_auth')), max_ms: number(key('max_ms')) || null,
        };
      });
      if (new Set(cases.map(item => item.id)).size !== cases.length) throw new Error('Give each API expectation a unique Test ID.');
      const file = data.get('openapi') as File;
      if (file?.size > 500000) throw new Error('OpenAPI input is limited to 500 KB.');
      const spec = file?.size ? parse(await file.text(), { maxAliasCount: 50 }) : null;
      if (spec !== null && (typeof spec !== 'object' || Array.isArray(spec))) throw new Error('The OpenAPI document must be an object.');
      const identities = Array.from({ length: identityCount }, (_, index) => {
        const get = (key: string) => value(`identity-${index}-${key}`);
        const secret = (key: string) => raw(`identity-${index}-${key}`);
        const login = get('login');
        const fields = login ? { [get('user_selector')]: secret('username'), [get('password_selector')]: secret('password') } : {};
        return {
          id: get('id'), role: get('role'), login_url: login || null, fields,
          headers: secret('token') ? { Authorization: `Bearer ${secret('token')}` } : {},
          credential_origins: lines(get('origins')), submit: login ? get('submit') : '',
          success_selector: login ? get('success') : '',
          login_requests: login ? [{ method: 'POST', url: get('post') }] : [],
        };
      });
      const payload = {
        request_id: requestId.current, assessment_type: assessmentType, target: value('target'), goal: value('goal'),
        identities, journeys: json(value('journeys') || '[]', 'list', 'Journeys'),
        access_rules: json(value('access_rules') || '[]', 'list', 'Access rules'),
        excluded_paths: value('excluded') ? lines(value('excluded')) : undefined, allowed_origins: lines(value('origins')),
        traces: browserEnabled && checked('traces'), screenshots: browserEnabled && checked('screenshots'), headed: browserEnabled && checked('headed'),
        allow_writes: checked('allow_writes'), headers, zap_key: zapKey,
        api_cases: cases, openapi: spec, authorized: checked('authorized'), cloud_consent: checked('cloud_consent'),
      };
      const result = await api<{ id: string }>('/assessments', { method: 'POST', body: JSON.stringify(payload) });
      form.reset();
      setIdentityCount(0);
      setApiCount(0);
      requestId.current = crypto.randomUUID();
      onStarted(result.id);
    } catch (error) {
      setError(error instanceof SyntaxError ? 'Invalid JSON or YAML. Check the structured input fields.' : (error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return <>
    <h1>{title}</h1>
    <p className="muted">{assessmentType === 'browser'
      ? 'Explore pages, interact with controls and verify configured browser journeys. API traffic is observed, without scheduling standalone API tests.'
      : assessmentType === 'api'
        ? 'Test API endpoints and response expectations directly, without opening a browser. Add endpoints or an API specification; otherwise the base URL receives a read-only smoke check.'
        : 'Discover and assess your website and APIs together, with browser actions linked to observed API traffic.'}</p>
    <form onSubmit={submit} onChange={() => { requestId.current = crypto.randomUUID(); }}>
      <fieldset disabled={busy}>
        <Field label="Additional test identities" hint="Choose 0–5 extra test accounts to explore signed-in behaviour or compare permissions. Anonymous exploration is included automatically; use 0 if no accounts are needed."><input type="number" min="0" max="5" value={identityCount}
          onChange={e => setIdentityCount(Math.max(0, Math.min(5, Number(e.target.value))))} /></Field>
        <div className="panel form-main">
          <Field label="Application / API base URL" hint="Enter the full starting address, including http:// or https:// and a port if needed. Example: https://app.example.com/. Only assess applications you are permitted to test."><input name="target" type="url" required placeholder="Example: https://app.example.com/" defaultValue="http://127.0.0.1:8765/" /></Field>
          <Field label="Assessment goal" hint="Describe the areas you want assessed in plain language. This guides prioritisation; formal checks come from your rules or specification."><textarea name="goal" placeholder="Example: Explore the catalogue and check that private data requires sign-in." maxLength={2000} defaultValue={assessmentType === 'browser' ? 'Explore reachable pages and controls, verify configured form journeys, and report browser evidence and coverage gaps.' : assessmentType === 'api' ? 'Test API endpoints against supplied expectations and specifications, compare permitted access, and report evidence and coverage gaps.' : 'Discover reachable application states and API operations, test supported expectations, and report evidence and coverage gaps.'} /></Field>
          {apiEnabled && <ApiExpectations count={apiCount} onCountChange={setApiCount} />}
          {Array.from({ length: identityCount }, (_, index) => {
            const name = (key: string) => `identity-${index}-${key}`;
            return <Section title={`Test identity ${index + 1}`} key={index} open>
              <div className="grid two">
                <Field label="Identity ID" hint="Give this account a unique alias, such as owner or reviewer. Use letters, numbers, hyphens or underscores, not the actual username. Refer to this alias in journeys and access rules."><input name={name('id')} required placeholder="Example: owner" defaultValue={`user${index + 1}`} /></Field>
                <Field label="Role" hint="A descriptive label for the account, such as user or administrator. It does not grant permissions; access rules define what the tests expect."><input name={name('role')} placeholder="Example: administrator" defaultValue="user" /></Field>
              </div>
              {browserEnabled && <><Field label="Login page URL (blank for header-only identity)" hint="Enter the full page address containing the sign-in form, for example https://app.example.com/login. Leave blank if this account authenticates only with a bearer token."><input name={name('login')} type="url" placeholder="Example: https://app.example.com/login" /></Field>
              <div className="grid two">
                <Field label="Username CSS selector" hint={'The page element to fill with the username. Example: #username means an element with id="username". Ask the application team if you do not know the selector.'}><input name={name('user_selector')} placeholder="Example: #username" defaultValue="#username" /></Field>
                <Field label="Username" hint="Enter this test account’s sign-in name or email exactly as used by the application. Used only when a login page is configured."><input name={name('username')} placeholder="Example: test.user@example.com" autoComplete="off" /></Field>
                <Field label="Password CSS selector" hint={'The password field’s CSS selector, for example #password or input[name="password"]. Used only for a configured login form.'}><input name={name('password_selector')} placeholder="Example: #password" defaultValue="#password" /></Field>
                <Field label="Password" hint="Enter the test account’s password. It is masked here, kept in memory and excluded from saved assessment settings."><input name={name('password')} type="password" placeholder="Enter the test account password" autoComplete="new-password" /></Field>
                <Field label="Login submit CSS selector" hint="The sign-in button’s CSS selector, for example #sign-in. The browser clicks this after filling the credentials."><input name={name('submit')} placeholder="Example: #sign-in" defaultValue="#sign-in" /></Field>
                <Field label="Login success CSS selector" hint="An element visible after successful login, such as #account-menu. The assessment checks this to confirm the correct account is signed in."><input name={name('success')} placeholder="Example: #account-menu" defaultValue="#signed-in" /></Field>
              </div>
              <Field label="Exact permitted login POST URL" hint="The full API address used to submit login, for example https://app.example.com/api/login. This can differ from the login page URL; only this declared login write is allowed."><input name={name('post')} type="url" placeholder="Example: https://app.example.com/api/login" /></Field></>}
              <Field label="Identity bearer token (optional)" hint="Paste this account’s access token without the word Bearer. Leave blank when using form login only."><input name={name('token')} type="password" placeholder="Example: your-access-token (without Bearer)" autoComplete="new-password" /></Field>
              <Field label="Credential destination origins (blank means target origin)" hint="If needed, list the exact origins allowed to receive this account’s credentials, one per line. Example: https://api.example.com. No paths; extra origins must also be included in allowed scope."><textarea name={name('origins')} placeholder={'Example:\nhttps://app.example.com\nhttps://api.example.com'} /></Field>
            </Section>;
          })}
          <Section title={assessmentType === 'browser' ? 'Form journeys and discovery options' : assessmentType === 'api' ? 'Access rules and discovery options' : 'Form journeys, ownership rules and discovery options'}>
            <p className="muted">Use the examples below to describe optional workflows and access expectations. Keep account credentials in the identity fields.</p>
            {browserEnabled && <Field label="Form journeys (JSON list)" hint="Describe the fields to fill, button to click and expected result. The example is a read-only search: replace its URL, selectors and text to match your app. Leave blank for none. Writes also require exact permitted requests, disposable_data: true and executable cleanup."><textarea name="journeys" className="code-input" rows={12} placeholder={'Example:\n' + JSON.stringify([{
              id: 'search-products', identity: 'anonymous', url: 'https://app.example.com/products',
              fields: { '#search': 'Laptop' }, submit: '#search-button',
              expected_selector: '#results', expected_text: 'Laptop',
            }], null, 2)} /></Field>}
            {apiEnabled && <Field label="Role and ownership rules (JSON list)" hint="Define who should access a resource. Replace the example URL and use the aliases of your configured identities; anonymous means a signed-out visitor. Leave blank for none."><textarea name="access_rules" className="code-input" rows={12} placeholder={'Example:\n' + JSON.stringify([{
              id: 'private-item', url: 'https://app.example.com/api/items/1',
              owner: 'owner', allowed: ['owner'], denied: ['other', 'anonymous'],
            }], null, 2)} /></Field>}
            <Field label="Excluded path prefixes — one per line" hint="Enter paths the assessment must avoid, one per line, for example /logout or /billing. Matching path prefixes are blocked on allowed origins. Leave blank to use /logout and /signout."><textarea name="excluded" placeholder={'Example:\n/logout\n/signout\n/billing'} /></Field>
            {browserEnabled && <Check name="traces" hint="Enable to download browser action, snapshot and network recordings for troubleshooting. Leave off when this sensitive evidence is not needed.">Retain local Playwright traces. Traces may include credentials, page content and network bodies; no trace is sent to OCI.</Check>}
          </Section>
          <Section title="Scope, credentials, and evidence">
            <Field label="Additional allowed origins — one per line" hint="Add other authorised HTTP(S) origins, one per line, for example https://api.example.com or http://127.0.0.1:9000. Include ports but no paths. The target origin is included automatically."><textarea name="origins" placeholder={'Example:\nhttps://api.example.com\nhttp://127.0.0.1:9000'} /></Field>
            <Field label="API headers (JSON object)" hint="Enter string header names and values. Leave blank for none. Do not add Host, Content-Length or proxy headers. Entered values are masked and sent only to permitted destinations."><textarea name="headers" placeholder={'Example:\n' + JSON.stringify({ 'X-Tenant-ID': 'test-team', Accept: 'application/json' }, null, 2)} className="code-input secret-input" autoComplete="off" spellCheck={false} /></Field>
            <Field label="Bearer token (optional)" hint="Paste the shared access token without the word Bearer. This adds an Authorization header. For separate user accounts, use each identity’s token field instead."><input name="bearer" type="password" placeholder="Example: your-access-token (without Bearer)" autoComplete="new-password" /></Field>
            {browserEnabled && <><Check name="allow_writes" hint="Enable only when your form journeys use disposable test data and specify how to remove it. This does not allow arbitrary changes to application data.">Allow configured disposable-data write journeys with executable cleanup.</Check>
            <Check name="screenshots" hint="Enable to save page images as downloadable evidence. Leave off if the application displays information you should not retain.">Retain page screenshots locally. Images may contain displayed data and are not redacted.</Check>
            <Check name="headed" checked hint="Enable to watch the browser on the machine running the assessment service. Turn off to run the same browser checks without a visible window.">Show the browser while assessing</Check></>}
          </Section>
          <Check name="authorized" required hint="Required before starting. Confirm you have permission from the application owner for the selected scope, accounts and test data.">I am authorised to assess all declared origins and test resources.</Check>
          <Check name="cloud_consent" required hint="Required for AI-assisted planning. Selected redacted observations go to the configured OCI model; credentials, screenshots and trace files are not sent to it.">Allow selected redacted observations to be sent to OCI.</Check>
          {error && <Notice error>{error}</Notice>}
          <button className="primary" type="submit">{busy ? 'Starting assessment…' : 'Start assessment'}</button>
        </div>
      </fieldset>
    </form>
  </>;
}
