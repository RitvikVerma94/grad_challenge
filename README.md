# Local VAPT assessment

A small Streamlit application that coordinates Playwright MCP and ZAP MCP.
Choose the fixed **deterministic** controller or **OCI AI-assisted** mode.
OCI mode is implemented and tested with synthetic model responses. A live
model connection test and a full OCI-assisted assessment passed using the
supplied model and local API-key profile.
Neither mode claims verified exploitation.

## Architecture

```text
Streamlit → FastAPI → background assessment task → validated controller
                                                ├─ Playwright MCP → ZAP proxy → local target
                                                └─ ZAP MCP → passive findings / HTTP headers
                     └─ SQLite status + per-assessment HTML / JSON
```

The worker runs in the backend process, independently of Streamlit reruns.
Use a single backend process and one uvicorn worker. Only one assessment runs
at a time. No queue service, database server, or additional assessment tools.

In OCI mode, the model chooses up to two extra visits from user-supplied or
discovered same-origin candidates. The controller validates every choice.
It then explains up to 20 collected findings, linked by finding index.
The OCI Python SDK is used directly; no LangChain or separate cloud agent
service is needed. Deterministic mode does not load OCI credentials or call OCI.

## OCI setup

`oci_settings.json` contains the endpoint, model ID and compartment ID supplied
from your OCI Console code sample. It selects the `DEFAULT` profile from
`C:\Users\ritviver\.oci\config`. The settings file contains no private key.

1. In CMD, create the credentials folder:
   `if not exist "%USERPROFILE%\.oci" mkdir "%USERPROFILE%\.oci"`.
2. In OCI Console, select your profile → User settings → API Keys → Add API Key.
3. Generate a key pair, download its private key to
   `C:\Users\ritviver\.oci\oci_api_key.pem`, and click Add.
4. Copy the Configuration File Preview into a local file opened with
   `notepad "%USERPROFILE%\.oci\config"`. Save as `config`, not `config.txt`.
5. Keep its actual `user`, `tenancy`, and `fingerprint`, use `[DEFAULT]`, and set:

```ini
region=ap-hyderabad-1
key_file=C:/Users/ritviver/.oci/oci_api_key.pem
```

Keep the PEM file and any passphrase local, outside the project. The key uses
your existing OCI user's permissions; the user must already have permission
to call this model in the supplied compartment. The current adapter uses an
API signing-key profile, rather than a CLI session-token profile.

Install the SDK and validate the config without sending data:

```cmd
cd /d C:\Users\ritviver\Downloads\grad_challenge
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m app.oci_ai --check-config
```

Then run a small connection request containing no assessment data:

```cmd
.venv\Scripts\python.exe -m app.oci_ai
```

The user installed the SDK after disconnecting the VPN that blocked PyPI.
Local config validation and a live model connection request then succeeded
on 29 November 2026. That test sent only a connection-test prompt, with no
assessment data. A subsequent full OCI-assisted assessment also passed, as
recorded in Verification below.

After authentication and the connection test succeed, select **OCI AI-assisted**
in the dashboard and allow sending redacted lab observations to OCI. The model
receives bounded URLs, page titles/statuses, and selected finding descriptions
and remediation. HTTP evidence headers, bodies, private keys, and MCP keys are
excluded. Redaction is best effort; use dummy lab data.

The initial target is always visited. The optional API URL is a candidate in
OCI mode, so the model may choose not to visit it. At most two planning calls
and one explanation call are made. Action reasons appear in Activity and
AI decisions. Invalid model output or OCI service failures fail the assessment
and preserve collected results; the app does not silently change to deterministic
mode. An already-sent SDK request may finish after cancellation, but no further
assessment actions execute. Request timeouts are bounded and automatic retries
are disabled. No model-generated code is executed.

References: [API signing keys](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/apisigningkey.htm),
[OCI config](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/sdkconfig.htm).

## Start on Windows (CMD)

The original checkout is at `C:\Users\ritviver\Downloads\grad_challenge`.
On another computer, replace that path in the commands with your checkout path.
Install Python 3.12, Node.js, and ZAP with MCP Integration. In the checkout,
create your own Python environment once:

```cmd
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Use your own OCI profile and ZAP MCP key. Review the included
[ZAP MCP fix instructions](data/zap_mcp_fix/README.md) if using MCP 0.4.0.
The bundled demo no longer depends on the neighbouring `vapt_local_checks` folder.

For the original laptop:
The project `.venv` and application dependencies were created here. The old
`vapt_local_checks` environment, scripts, and results were left intact.
The old environment's base Python was unavailable in the Codex session, so
the new environment uses the available bundled Python 3.12 interpreter.

Keep each of the following running in its own CMD window, plus ZAP desktop.
There is no need to reinstall packages or download browsers for these steps.

### 1. Existing demo application

```cmd
cd /d C:\Users\ritviver\Downloads\grad_challenge
.venv\Scripts\python.exe demo_app.py
```

Open http://127.0.0.1:8765/ to see the demo. The bundled file listens on
**8765**, even though the previous conversation also mentioned 8000.
The optional API URL is http://127.0.0.1:8765/api/items.
The demo is intentionally missing security headers and uses dummy data.

### 2. ZAP desktop, proxy, and MCP

Open your existing OWASP ZAP installation. Use a temporary session dedicated
to this application. Keep the desktop application open.

- In Tools → Options → Network → Local Servers/Proxies, confirm the local
  proxy is listening on `localhost:8080` or `127.0.0.1:8080`.
- In Tools → Options → MCP Integration, enable the MCP server. Use the exact
  endpoint shown there; the expected HTTP endpoint is `http://127.0.0.1:8282`.
- Keep the MCP security key enabled. Copy it for the dashboard's password
  field. It is separate from the ZAP API key; this app needs no ZAP API key.
- Reuse your previously working transport settings. If Secure Only is
  enabled, use its configured HTTPS endpoint and a trusted certificate.

If your proxy/MCP endpoints differ, set these in the **backend CMD window**
before the command in step 4:

```cmd
set "ZAP_PROXY_URL=http://127.0.0.1:8080"
set "ZAP_MCP_URL=http://127.0.0.1:8282"
```

### 3. Playwright MCP

In another CMD window:

```cmd
cd /d C:\Users\ritviver\Downloads\grad_challenge
npx --no-install @playwright/mcp --host 127.0.0.1 --port 8931 --isolated
```

This uses the existing cached npm package. If it reports that the package
is missing, npm needs permission to fetch it. For the version reported by
your npm error, run:

```cmd
npx --yes @playwright/mcp@0.0.86 --host 127.0.0.1 --port 8931 --isolated
```

This permits npm to download the MCP package into its cache; it does not
run a browser installation command. Do not add a trailing backslash.
If your earlier
working command selected a particular browser or executable, keep that
option. A browser is only needed when an assessment begins.

The expected endpoint is `http://127.0.0.1:8931/mcp`. To use a different one,
set `PLAYWRIGHT_MCP_URL` in the backend CMD window. The server must expose
`browser_run_code` (or its newer name `browser_run_code_unsafe`) and `browser_close`.

The app creates a fresh browser context for each assessment and explicitly
sets its ZAP proxy. Do not use this MCP server for another task concurrently.

### 4. Backend

```cmd
cd /d C:\Users\ritviver\Downloads\grad_challenge
.venv\Scripts\python.exe -m uvicorn app.api:app --host 127.0.0.1 --port 8001 --no-access-log
```

The key can be entered in the dashboard, or supplied through `ZAP_MCP_KEY`
in this backend process's environment. Keys are kept out of persisted run
records and reports. Do not paste keys into chat or commit them.

### 5. Dashboard

```cmd
cd /d C:\Users\ritviver\Downloads\grad_challenge
.venv\Scripts\python.exe -m streamlit run ui.py --server.address 127.0.0.1 --server.port 8501 --server.headless true --browser.gatherUsageStats false
```

Open http://127.0.0.1:8501/. Enter the target, optional API URL, and MCP key.
Confirm authorization, then select **Start assessment**.

The Activity tab updates every two seconds. Stop cancels actual worker work
and attempts browser cleanup. Findings include severity, confidence, rule,
evidence and remediation where ZAP supplies them. Reports are available after
completion, failure, timeout, or cancellation. Use **Load recent assessments**
to recover an assessment after a dashboard refresh.

Ctrl+C stops each CMD service. If the backend is forcibly terminated or browser
cleanup fails, restart the MCP servers before starting another assessment.

## Scope and result interpretation

- Only HTTP local lab targets on localhost, 127.0.0.1, or [::1] are accepted.
- The optional API URL must have the same scheme, hostname, and port.
- Only supplied pages are visited. There is no crawler, automatic form
  submission, login, or active scanner.
- Same-origin GET/HEAD requests are fetched through ZAP with unique run
  markers. Redirects, other origins/methods, service workers, and WebSockets
  are blocked. A page requiring these features may fail or have limited coverage.
- Every supplied URL must appear in ZAP's current-run sites tree before an
  assessment can complete. Zero alerts with traffic evidence is a valid result;
  missing traffic or an unknown resource schema is a failure.
- Findings are **scanner-reported**. The app never promotes them to verified.
- ZAP's shared session is not erased. Only matching origin/run-marker findings
  and selected matching HTTP headers are persisted. Scanner deduplication or
  systemic alerts can omit observations; the marker is not full ZAP isolation.
- Cookies, authorization headers, known MCP keys and common token query
  values are redacted. Bodies and screenshots are not stored. Use dummy
  lab data: redaction is not a general-purpose data-loss-prevention system.
- A run lasts at most 240 seconds plus bounded browser cleanup; the passive
  queue has a 90-second limit. No retry silently starts a second assessment.
- The backend/UI are local, single-user services. Keep their loopback bindings.

## Files

| File | Purpose |
|---|---|
| `ui.py` | Streamlit form, activity, findings, reports |
| `app/api.py` | Start/status/cancel/report API and one-job limit |
| `app/worker.py` | Background workflow, timeouts, cleanup |
| `app/controller.py` | Fixed plan and action validation |
| `app/mcp_tools.py` | MCP transport, scoped browser, ZAP parsing |
| `app/core.py` | URL validation, redaction, HTML report |
| `app/storage.py` | SQLite persistence and exports |
| `tests/test_workflow.py` | Synthetic MCP workflow tests |

Results are under `data/<assessment-id>/results.json` and `report.html`.
Status/events are stored in `data/assessments.db`. These are ignored by Git.
Deleting a run folder does not delete its SQLite record.

## Verification

```cmd
.venv\Scripts\python.exe -m unittest discover -s tests -v
.venv\Scripts\python.exe -m pip check
```

The automated tests use synthetic MCP responses, not a real scanner. They
check run isolation, duplicate submissions, authorization/scope rejection,
zero findings, missing proxy evidence, tool failure, cancellation, timeout,
HTML escaping, credential redaction, and report export.

On 29 November 2026, all 17 automated tests passed, including OCI candidate
validation, explanation references, cloud-consent enforcement, a synthetic
OCI-guided assessment, the installed
ZAP add-on's text queue response, the real SDK
transport using mocked HTTP responses, renamed Playwright tool support, and Streamlit
rendering of a completed synthetic assessment and both report download
controls. Dependency checks also passed. Backend and dashboard startup were
verified at ports 8001 and 8501.

The live Playwright MCP adapter also visited both existing demo URLs through
the configured ZAP proxy, received HTTP 200 for each, and closed the browser.
The live retry confirmed ZAP MCP authentication, passive queue handling, and
current-run proxy coverage. It then exposed ZAP MCP 0.4.0's known non-ASCII
`Content-Length` bug while retrieving alert details. The official fix is
listed as unreleased in the ZAP add-on changelog. A locally compiled copy
containing only that upstream one-line fix is in `data/zap_mcp_fix/`.
After user approval and ZAP shutdown, the patched add-on was installed at
`C:\Users\ritviver\ZAP\plugin\mcp-alpha-0.4.0.zap` and its SHA-256 verified.
The original is backed up as `data/zap_mcp_fix/mcp-original.jar`.
The combined live assessment passed after restarting ZAP with the fix:

| Evidence | Observed result |
|---|---|
| Assessment | `a119c92e-ebaa-4074-84ce-d99454f421ec` |
| Date | 29 November 2026 |
| Target | `http://127.0.0.1:8765/` and `/api/items` |
| Status / duration | Completed / 9.58 seconds |
| Current-run traffic in ZAP | Both supplied URLs observed |
| Scanner finding instances | 7: 2 Medium, 4 Low, 1 Informational |
| Supporting evidence | 2 redacted HTTP header entries |
| Cleanup | Browser context and MCP browser closed |
| Exports | HTML exists; JSON matches the saved assessment |

All saved finding URLs were verified to match the assessment origin and run
marker. This confirms the local passive workflow; findings remain
scanner-reported. Active scanning and authenticated coverage are not
implemented. Live cancellation and repeated-run isolation have not
yet been verified against the real services; those paths have synthetic tests.

### Live OCI-assisted assessment

On 29 November 2026, assessment `08ddb814-bcca-4215-8f80-10e65247343a`
completed in 20.27 seconds in OCI mode. Two actual model calls were made:
one selected the supplied `/api/items` candidate for additional coverage, and
one produced seven finding explanations. The controller validated the chosen
URL and the explanation references before accepting them.

ZAP observed both visited URLs. The run retained seven scanner-reported
finding instances (2 Medium, 4 Low, 1 Informational), two HTTP header evidence
entries, and successful browser cleanup. All finding URLs matched this run's
origin and marker. The JSON export matched the saved assessment, and the
HTML report was present. The model did not change scanner severity or
verification status. This confirms the local end-to-end OCI workflow; it
does not establish broader vulnerability coverage or confirmed exploitation.

Reproducing the live result requires your running ZAP and Playwright MCP
services and the correct ZAP MCP key. Automated fixture findings are separate
from the live assessment recorded above.

Official references: [ZAP MCP resources](https://www.zaproxy.org/docs/desktop/addons/mcp-integration/mcp-resources/),
[ZAP MCP tools](https://www.zaproxy.org/docs/desktop/addons/mcp-integration/mcp-tools/),
[Playwright MCP](https://github.com/microsoft/playwright-mcp).
