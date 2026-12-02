# Application Assurance

A local Oracle-inspired workspace for authorised black-box web and API
assessment. Start with a **base URL**; endpoint-by-endpoint entry is optional.
The included application is a resettable validation fixture, not the only target.

## Architecture

```text
Streamlit → FastAPI → one background worker → explicit LangGraph workflow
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
  structured candidates. Priority rules build the shortlist; OCI must choose
  the action. Invalid or unavailable OCI decisions stop the assessment. The model
  cannot supply JavaScript, arbitrary tools, selectors or request bodies.
- **SQLite** persists application states, action edges, API operations, the queue,
  assertions, replay attempts, resource cleanup and evidence references. Separate
  LangGraph checkpoints contain only workflow cursor data, not credentials/DOM.
- **Schemathesis** generates bounded positive examples for supported read-only
  OpenAPI operations, including query and path parameters. Generation is offline;
  all requests go through the same Playwright policy gate and ZAP proxy.
- **ZAP MCP** supplies passive findings correlated to this run's history using
  `X-VAPT-Assessment`. No query-string markers are added.
- HTML/JSON reports retain coverage, assertions, replay classifications and
  evidence references. Old saved assessments remain readable; new runs use one OCI discovery workflow.

## Install and start on Windows

From this project directory, using Python 3.12+ and installed Google Chrome:

```cmd
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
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
| Dashboard | `http://127.0.0.1:8501` |

Use a separate terminal for each command:

```cmd
.venv\Scripts\python.exe demo_app.py
```

```cmd
.venv\Scripts\python.exe -m uvicorn app.api:app --host 127.0.0.1 --port 8001 --no-access-log
```

```cmd
.venv\Scripts\python.exe -m streamlit run ui.py --server.address 127.0.0.1 --server.port 8501 --server.headless true
```

The fixture is optional. **No Playwright MCP/npm server is needed.** Stop each
terminal with Ctrl+C. Stop a running assessment through the dashboard first so
its disposable-data cleanup can run. On backend restart, interrupted assessments
are marked interrupted; in-flight writes are never automatically resumed.

Enter the ZAP **MCP key** under sidebar → Local connection, or set `ZAP_MCP_KEY`
locally before starting the backend. Do not commit it. `ZAP_PROXY_URL`,
`ZAP_MCP_URL`, `VAPT_API_URL`, `VAPT_DATA_DIR` and `PLAYWRIGHT_CHANNEL` override
local defaults. The default browser channel is `chrome`.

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

Choose **New assessment**, enter the base URL, confirm authorisation and OCI
data consent, then start. Every assessment discovers and tests the website and
its APIs through the same OCI/LangGraph workflow. There are no web/API, execution
or automatic-discovery mode switches. Individual API expectations and OpenAPI
upload remain optional.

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

The main inputs are actions, HTTP requests and total seconds. Defaults are
30 actions, 150 requests and 300 seconds. Advanced inputs bound states, journey
depth, replay attempts, minimisation attempts and generated examples.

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
   trace retention if wanted. Use 50 actions, 180 requests and 300 seconds.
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

Tests use real Chrome/Playwright against local HTTP fixtures and a recording
proxy. ZAP responses and model choices are test doubles unless an explicit live
run is reported separately. Tests cover discovery without a schema, generated
schema inputs, identity isolation, ownership replay, dependency-aware reduction,
cleanup on cancellation, budgets, credential redaction and the single OCI workflow, including rejection of removed mode parameters.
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
| `ui.py`, `.streamlit/config.toml` | Dashboard, inputs, history, coverage and evidence |
| `app/api.py`, `app/contracts.py` | Validated inputs, private credential handoff and job lifecycle |
| `app/workflow.py` | Explicit LangGraph nodes, scheduler, rules, provisioning and cleanup |
| `app/discovery.py` | Shared policy, fingerprints and persistent inventory records |
| `app/blackbox.py` | Direct discovery, identity sessions, network observations and traces |
| `app/schema_tests.py` | Offline Schemathesis generation |
| `app/verification.py` | Reproduction classification and bounded reduction |
| `app/worker.py` | Model/ZAP lifecycle, cancellation and final export |
| `app/storage.py`, `app/core.py` | SQLite, redaction and HTML/JSON reports |
| `app/playwright_tools.py` | Shared browser lifecycle, scope validation and screenshots |
| `demo_app.py`, `examples/` | Rich disposable fixture and sample inputs |
