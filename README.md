# Application Assurance

A local Oracle-inspired workspace for authorised black-box web and API
assessment. Start with a **base URL**; endpoint-by-endpoint entry is optional.
The included application is a resettable validation fixture, not the only target.

## Architecture

```text
React → FastAPI → one background worker → explicit LangGraph workflow
                                                ↓
                          discover → prioritise → OCI choice → execute
                              ↑                           ↓
                      states + API inventory ← observations
                                                ↓
                           replay → minimise → passive ZAP → report
```

- **Direct Playwright Python** discovers controls, navigates, fills configured
  forms, creates isolated identity sessions, captures traffic and executes APIs.
- **LangGraph** controls the workflow. OCI selects only from a bounded list of
  structured candidates. A local scheduler balances task categories and identities,
  then favours older waiting tasks within the least-served groups. OCI must choose
  the action. Invalid or unavailable OCI decisions stop the assessment. The model
  cannot supply JavaScript, arbitrary tools, selectors or request bodies.
- **SQLite** persists application states, action edges, API operations, the queue,
  assertions, replay attempts, resource cleanup and evidence references. Separate
  LangGraph checkpoints contain only workflow cursor data, not credentials/DOM.
- **Schemathesis** generates bounded positive examples for supported read-only
  OpenAPI operations, including query and path parameters. Schema-checked scalar
  query mutations add boundary and negative cases. Generation is offline;
  all requests go through the same Playwright policy gate and ZAP proxy.
- Generated positive/boundary cases use documented successful responses.
  Negative query cases use explicit documented 400/422 rejection responses.
  Missing rejection contracts or authentication-blocked generated checks are
  inconclusive, not passes or scanner findings. Generated writes remain disabled.
- Browser journeys use condition-based Playwright assertions. JavaScript errors,
  console errors, blocked/failed requests and HTTP error responses are bounded,
  redacted diagnostics associated with identity, action and phase. Diagnostics
  are supporting evidence; timing alone does not prove causation or test failure.
  Diagnostics are capped at 200 records per assessment and shown in a separate tab.
  Generation is capped at 30 total cases, with up to the configured example count
  per category and supported operation. Negative mutations currently target scalar
  query parameters; they do not fuzz credentials, request bodies or write methods.
- **ZAP MCP** supplies passive findings correlated to this run's history using
  `X-VAPT-Assessment`. No query-string markers are added.
- HTML/JSON reports retain coverage, assertions, replay classifications and
  evidence references. Old saved assessments remain readable; new runs use one OCI discovery workflow.

## Install and start on Windows

From this project directory, using Python 3.12+, Node.js 22.12+ (or 24+), npm,
and installed Google Chrome:

```cmd
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
cd frontend
npm ci
npm run build
cd ..
```

If the corporate VPN blocks PyPI, install packages using an approved network
connection that can reach PyPI. Reconnect as required for your OCI endpoint.

Keep ZAP running with its proxy and MCP add-on enabled. Defaults:

| Service | Address |
|---|---|
| Target fixture | `http://127.0.0.1:8765/` |
| ZAP proxy | `http://127.0.0.1:8080` |
| ZAP MCP | `http://127.0.0.1:8282` |
| Backend | `http://127.0.0.1:8001` |
| Dashboard (built React, served by FastAPI) | `http://127.0.0.1:8001/` |
| Dashboard during frontend development | `http://127.0.0.1:8501/` |

Use a separate terminal for each command:

```cmd
.venv\Scripts\python.exe demo_app.py
```

```cmd
.venv\Scripts\python.exe -m uvicorn app.api:app --host 127.0.0.1 --port 8001 --no-access-log
```

Open **http://127.0.0.1:8001/**. FastAPI serves the built React dashboard and the
existing assessment APIs. No separate frontend server is needed for normal use.
Rebuild with `npm run build` from `frontend/` after changing the UI.

For frontend development, keep the backend running and use a separate terminal:

```cmd
cd frontend
npm run dev
```

Open **http://127.0.0.1:8501/** for automatic UI updates. Vite proxies assessment,
health, evidence and report requests to the backend. Set `VAPT_API_URL` in that
terminal if the backend uses a different address; no browser-side keys are needed.
`npm run preview` also supports that proxy for checking a production build locally.

The fixture is optional. **No Playwright MCP/npm server is needed.** Stop each
terminal with Ctrl+C. Stop a running assessment through the dashboard first so
its disposable-data cleanup can run. On backend restart, interrupted assessments
are marked interrupted; in-flight writes are never automatically resumed.

Enter the ZAP **MCP key** under the header’s Local connection, or set `ZAP_MCP_KEY`
locally before starting the backend. Do not commit it. `ZAP_PROXY_URL`,
`ZAP_MCP_URL`, `VAPT_DATA_DIR` and `PLAYWRIGHT_CHANNEL` override local backend
defaults. The default browser channel is `chrome`.

The React UI offers Overview, Browser assessment, API assessment and Combined
assessment navigation. Browser assessments explore pages and configured form
journeys, observing API traffic without scheduling standalone API checks. API
assessments use Playwright's HTTP request contexts without launching a browser;
provide endpoints, access rules or a specification, or the base URL receives a
read-only smoke check. API identities use tokens/headers, not browser form login.
Combined assessments retain browser/API discovery and correlation together.
Results open directly
from history or when a run starts; setup instructions stay in this README rather
than the customer-facing interface. Existing form sections and result tabs are
preserved. Its white header, red Oracle vector
wordmark and rounded cards follow the visual reference at oracle.com. The local
wordmark is sourced from that site's header; no remote images or fonts are needed.
It uses ordinary CSS and React state;
there is no additional UI framework or state-management library. Active results
poll every two seconds. Passwords, tokens and the ZAP key remain in memory and
are cleared on reload; they are not written to browser storage. Assessment links
use hash navigation, so refreshing a selected assessment works on either server.
Streamlit is no longer required. Existing saved assessments remain readable.

For HTTPS interception, trust the appropriate ZAP CA. Playwright API traffic
uses Node's certificate store; set `NODE_EXTRA_CA_CERTS` to the trusted CA PEM
before starting the backend. TLS verification is kept enabled.

## OCI

The existing `oci_settings.json` selects the endpoint, model, compartment,
config file and profile. API signing credentials stay in the local OCI profile;
private keys and passphrases do not belong in this repository.

```cmd
.venv\Scripts\python.exe -m app.oci_ai --check-config
.venv\Scripts\python.exe -m app.oci_ai
```

The first command validates local configuration without inference. The second
performs an actual async LangChain/OCI tool round trip. Agent runs send selected
redacted candidate descriptions to OCI after consent. Passwords, authorization
headers, authentication state and trace files are not sent to the model.
Third-party LangSmith tracing is disabled per workflow.

## Start an assessment

Choose **Browser assessment**, **API assessment** or **Combined assessment**,
enter the base URL, confirm authorisation and OCI data consent, then start.
Each uses the OCI/LangGraph workflow with task boundaries enforced for its
selected assessment type. There is no separate deterministic execution option.
Forms show only the inputs relevant to that type. Individual API expectations
and OpenAPI upload remain optional for API and Combined assessments.

Under **Optional API expectations**, set **Number of API expectations** to 0–20.
Each entry has its own unique test ID, method, full URL, expected status,
authentication check and optional request body, response schema and timing limit.
There is no need to write a JSON list to add more APIs. Imported specifications
and manual entries share the backend's 20-expectation limit. Every assessment
input has a short description with entry guidance; descriptions are also linked
to the controls for screen readers.
Structured text areas display example JSON as placeholder text. Examples are
never submitted as configured tests; blank optional lists and header objects
are treated as empty.

The engine discovers visible links, buttons, tabs, menus, dialogs, form fields
and selects. It automatically exercises conservatively classified read
interactions; uncertain actions and unconfigured forms are recorded as blocked.
Control state is checked before replaying a saved selector. Unsupported custom
widgets, cross-frame/shadow content and unstable application states can remain
unexplored. There is no claim of exhaustive discovery.

Browser-observed JSON/fetch operations become API inventory entries and bounded
read-only smoke checks. An observed status or example shape is **not** promoted
to an authoritative API contract. Explicit cases, access rules and supported
specifications provide assertions. Upload a locally bundled specification;
remote references are disabled. Generated writes are not executed automatically.

### Identities and login

Use **Additional test identities** to configure aliases such as `owner`, `other`
and `administrator`. Aliases must differ from actual login values so credential
redaction cannot corrupt graph identifiers. Each identity can have a local token
or a form-login recipe: login URL, field selectors, values, submit selector,
success selector and exact allowed login POST URL.

The executor creates a fresh browser/API context and verifies the configured
success selector before exploring as that identity. Anonymous exploration is
separate. Additional credential destinations must be explicitly declared as
allowed origins; by default credentials stay on the target origin.

Automatic arbitrary SSO, MFA, CAPTCHA solving, and browser storage-state upload
are not implemented. Login recipes must describe a supported flow. Use test
accounts and test data. Header-only identities work for supported API flows;
the workflow restores each identity before browser and API actions.

### Forms, disposable data and ownership rules

Under **Form journeys, ownership rules and discovery options**, provide optional
JSON recipes. A form journey contains a page URL, field values, submit selector,
expected visible selector/text, exact permitted write requests and executable
cleanup cases. Writes require the approval checkbox and `disposable_data: true`.

A `capture_url` can retain the response's top-level `id` as a local resource
binding. Cleanup URLs and access rules can use `{resource_id}`; access rules must
name their prerequisite journey. This first version supports one resource ID
per journey. More complex provisioning/dependency chains remain unsupported.

Ownership rules state who owns a resource and which identities are allowed or
denied access. Comparisons first establish successful owner access, then issue
read requests in isolated identities. A failing owner baseline makes the
comparison inconclusive. These rules are explicit expectations, not AI guesses.

## Three focused additions

1. **Role and ownership comparison:** execute the same read operation under
   configured identities, including anonymous, using explicit access rules.
2. **Failure minimisation:** replay a failed executable assertion in clean
   sessions with restored declared prerequisites. Classify it as reproduced,
   intermittent or inconclusive. Only reproduced failures are reduced; required
   fields and the trigger are retained. Write-response signatures must match,
   preventing a rejected request from masquerading as the original UI failure.
   Reduction finds a shorter confirmed sequence within budget, not a globally
   minimal sequence. No regression-test code export is included.
3. **Playwright trace evidence:** opt-in local trace archives include browser
   actions, snapshots and network data. They can contain credentials and private
   content; they are not redacted or uploaded to OCI. A trace is evidence, not an
   executable replay. API requests also have separate structured evidence.

Download a trace from **Evidence** and inspect it locally:

```cmd
.venv\Scripts\python.exe -m playwright show-trace path\to\trace.zip
```

## Budgets and coverage

Customers do not enter budgets or execution limits in the dashboard. The backend
uses its existing defaults: 30 actions, 150 requests and 300 seconds, plus bounded
states, journey depth, replay attempts, minimisation attempts and generated examples.
These remain service execution limits, not a claim of exhaustive coverage.

Every executor shares scope, credential-destination, exclusion, request and time
policies. Redirects, WebSockets, service workers and undeclared writes are
blocked. Exploration reserves capacity for verification. Up to 10 additional
requests and 20 seconds per cleanup batch are reserved for cleanup, with browser
shutdown also bounded. Current ZAP history correlation caps normal execution at
180 requests, regardless of a larger requested budget. Runtime limits can stop
verification; remaining findings remain inconclusive. Cleanup failures are
reported and stop further resource-creating replay.

The inventory reports independent dimensions: **discovered, observed, tested,
verified, failed, blocked and unexplored**. Here `verified` means a failed
executable assertion was reproduced; it does not mean an operation is secure.
ZAP findings stay scanner-reported. Replay does not automatically verify every
scanner rule or claim exploitability.

UI/API correlations include identity, action, execution phase, before/after state
and observed operations. Baseline/prerequisite traffic is distinguished where
observed. Polling detection is a candidate label, not proof. Timing alone never
establishes causation.

**ZAP Spider / Client Spider:** adapters automatically detect exposed MCP
capabilities and report policy blockers. They do not launch independent crawler
transports because those cannot yet enforce this worker's shared per-request
policy. The direct Playwright crawler is the active discovery executor. This
limitation is visible in the run rather than silently bypassing execution rules.

## Resettable fixture walkthrough

The fixture has dummy accounts, forms, a paginated catalog, menus, a dialog,
interaction-triggered APIs, note ownership and optional OpenAPI.

| Identity alias | Dummy username | Dummy password |
|---|---|---|
| `owner` | `alice` | `alice-demo` |
| `other` | `bob` | `bob-demo` |
| `administrator` | `admin` | `admin-demo` |

For each form-login identity use login page `/login`, selectors `#username`,
`#password`, submit `#sign-in`, success `#signed-in` and exact permitted POST
`http://127.0.0.1:8765/api/login`.

1. First run with only the base URL and no specification or identities.
2. Add `owner` and `other`, then paste
   `examples/fixture_journeys.json` and `examples/fixture_access_rules.json` into
   their JSON fields. Explicitly approve disposable-data writes. Enable local
   trace retention if wanted. The dashboard uses the service’s default execution limits.
3. Optionally upload `examples/fixture_openapi.json` to compare schema-assisted
   coverage with discovery alone.

By default the fixture intentionally exposes another signed-in user's note,
returns an incorrect status on `/api/broken`, and shows a stale save message.
These demonstrate role checks, contract failures and UI failure reduction.
`DEMO_VULNERABLE=0` before starting the fixture fixes these deliberate defects.
Restart the fixture to reset memory, or POST `{"confirm":"reset-disposable-fixture"}`
to its local `/api/reset` route when no assessment is running. Reset clears
sessions as well as notes. The assessor does not automatically reset arbitrary
applications.

## ZAP MCP patch

`data/zap_mcp_fix/` contains the previously tested 0.4.0 add-on patch, source,
diff, Java harness and installation notes. It fixes UTF-8 response length
handling. See its README before installing on a compatible ZAP version. Runtime
databases, reports, traces, authentication keys and environments are ignored by
Git; only the patch files are whitelisted under `data/`.

## Validation and source map

```cmd
.venv\Scripts\python.exe -m unittest discover -s tests -v
.venv\Scripts\python.exe -m pip check
```

Build React before running the tests. `tests/test_frontend.py` uses real Chrome
against the built UI and actual FastAPI routes with an isolated temporary database
and a synthetic assessment worker. It checks form payloads, YAML import,
credentials, consent, progress, cancellation, history, result tabs and downloads.
It never calls OCI or ZAP. UI validation screenshots are written under ignored
`data/frontend-validation/`.

Backend tests use real Chrome/Playwright against local HTTP fixtures and a recording
proxy. ZAP responses and model choices are test doubles unless an explicit live
run is reported separately. Tests cover discovery without a schema, generated
schema inputs, identity isolation, ownership replay, dependency-aware reduction,
cleanup on cancellation, internal limits, credential redaction and OCI planning.
Assessment-type checks verify browser-only queues, API execution without browser
launch, API replay and rejection of incompatible inputs. Legacy deterministic
mode and discovery-switch parameters remain rejected.
External HTTPS applications, arbitrary SSO, all crawler add-ons and exhaustive
security coverage are not established by these tests.

Live checks on the included fixture also completed through the dashboard:

- OCI selected five valid discovery candidates without fallback from a base URL
  with no declared endpoints. Four API operations were observed and ZAP traffic
  correlation and browser cleanup completed.
- A separate authenticated run observed seven operations and reproduced the
  deliberate ownership and UI failures. The form journey was reduced from three
  steps to two, local trace evidence was retained, and resource cleanup completed.
- HTML and JSON downloads returned successfully; saved structured results did
  not contain the fixture passwords. Trace archives remain unredacted by design.

| File | Responsibility |
|---|---|
| `frontend/src/App.tsx`, `NewAssessment.tsx`, `Assessment.tsx` | Dashboard navigation, inputs, history, live results, coverage and evidence |
| `frontend/src/api.ts`, `components.tsx`, `style.css` | Typed API requests, small shared components and Oracle-inspired styling |
| `frontend/vite.config.ts`, `package-lock.json` | Frontend build, development proxy and reproducible dependency installation |
| `app/api.py`, `app/contracts.py` | Validated inputs, private credential handoff and job lifecycle |
| `app/workflow.py` | Explicit LangGraph nodes, scheduler, rules, provisioning and cleanup |
| `app/scheduler.py` | Fair shortlists and accurate bounded OCI task descriptions |
| `app/discovery.py` | Shared policy, fingerprints and persistent inventory records |
| `app/blackbox.py` | Direct discovery, identity sessions, network observations and traces |
| `app/schema_tests.py` | Offline Schemathesis generation |
| `app/verification.py` | Reproduction classification and bounded reduction |
| `app/worker.py` | Model/ZAP lifecycle, cancellation and final export |
| `app/storage.py`, `app/core.py` | SQLite, redaction and HTML/JSON reports |
| `app/playwright_tools.py` | Shared browser lifecycle, scope validation and screenshots |
| `demo_app.py`, `examples/` | Rich disposable fixture and sample inputs |
