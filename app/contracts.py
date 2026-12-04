"""Assessment inputs and small validation helpers shared by UI and worker."""
import json
import re
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.core import origin, validate_url


def identity_secret_values(identity):
    """Usernames are identifiers; password/token values must be redacted."""
    def plain(value):
        return value.get_secret_value() if isinstance(value,SecretStr) else value
    headers = [plain(v) for v in identity.get('headers',{}).values()]
    return headers + [v.split(' ',1)[-1] for v in headers if v.lower().startswith('bearer ')] + [
        plain(value) for selector,value in identity.get('fields',{}).items()
        if re.search(r'pass|secret|token|key|pin|otp',selector,re.I)]


class APICase(BaseModel):
    id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,40}$")
    url: str
    method: Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    body: dict | list | None = None
    expected_status: int = Field(default=200, ge=100, le=599)
    json_schema: dict | None = None
    requires_auth: bool = False
    max_ms: int | None = Field(default=None, ge=1, le=120000)


class RequestPermission(BaseModel):
    method: Literal['POST', 'PUT', 'PATCH', 'DELETE']
    url: str


class Identity(BaseModel):
    id: str = Field(pattern=r'^[a-zA-Z0-9_-]{1,30}$')
    role: str = Field(default='user', max_length=50)
    headers: dict[str, SecretStr] = Field(default_factory=dict)
    credential_origins: list[str] = Field(default_factory=list,max_length=5)
    login_url: str | None = None
    fields: dict[str, SecretStr] = Field(default_factory=dict)
    submit: str = ''
    success_selector: str = ''
    login_requests: list[RequestPermission] = Field(default_factory=list, max_length=5)


class FormJourney(BaseModel):
    id: str = Field(pattern=r'^[a-zA-Z0-9_-]{1,30}$')
    identity: str = 'anonymous'
    url: str
    fields: dict[str, str] = Field(default_factory=dict)
    submit: str
    writes: list[RequestPermission] = Field(default_factory=list, max_length=5)
    expected_selector: str
    expected_text: str
    disposable_data: bool = False
    capture_url: str | None = None
    cleanup: list[APICase] = Field(default_factory=list, max_length=5)


class AccessRule(BaseModel):
    id: str = Field(pattern=r'^[a-zA-Z0-9_-]{1,30}$')
    url: str
    owner: str
    allowed: list[str] = Field(default_factory=list)
    denied: list[str] = Field(default_factory=list)
    prerequisite: str | None = None
    denied_statuses: list[int] = Field(default_factory=lambda: [401, 403, 404])


class AssessmentRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    request_id: UUID
    target: str
    assessment_type: Literal['browser', 'api', 'combined'] = 'combined'
    goal: str = Field(default="Discover reachable web states and API operations; test supported expectations and report evidence.", max_length=2000)
    allowed_origins: list[str] = Field(default_factory=list, max_length=10)
    api_cases: list[APICase] = Field(default_factory=list, max_length=20)
    openapi: dict | None = None
    allow_writes: bool = False
    headers: dict[str, SecretStr] = Field(default_factory=dict)
    zap_key: SecretStr = SecretStr("")
    authorized: Literal[True]
    cloud_consent: bool = False
    screenshots: bool = False
    headed: bool = True
    identities: list[Identity] = Field(default_factory=list, max_length=5)
    journeys: list[FormJourney] = Field(default_factory=list, max_length=10)
    access_rules: list[AccessRule] = Field(default_factory=list, max_length=20)
    traces: bool = False
    excluded_paths: list[str] = Field(default_factory=lambda: ['/logout', '/signout'])
    max_states: int = Field(default=40, ge=1, le=100)
    max_depth: int = Field(default=8, ge=1, le=20)
    replay_attempts: int = Field(default=2, ge=0, le=3)
    minimisation_attempts: int = Field(default=5, ge=0, le=15)
    generated_examples: int = Field(default=2, ge=0, le=5)
    max_actions: int = Field(default=30, ge=3, le=100)
    max_requests: int = Field(default=150, ge=5, le=500)
    timeout_seconds: int = Field(default=300, ge=30, le=600)


def canonical_origin(url):
    url = validate_url(url)
    scheme, host, port = origin(url)
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}" + (f":{port}" if port != (443 if scheme == "https" else 80) else "")


def import_openapi(spec, base):
    """Import declared read-only operations. No remote references are fetched."""
    cases, skipped = [], []
    for path, operations in spec.get("paths", {}).items():
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            raise ValueError("OpenAPI paths must be relative paths beginning with one slash.")
        if "{" in path:
            skipped.append(f"{path}: supply a concrete URL for path parameters")
            continue
        for method, operation in operations.items():
            if method.lower() not in {"get", "head", "options"}:
                continue
            if not isinstance(operation, dict):
                continue
            parameters = operations.get("parameters", []) + operation.get("parameters", [])
            if any(p.get("required") for p in parameters if isinstance(p, dict)):
                skipped.append(f"{method.upper()} {path}: supply required parameters explicitly")
                continue
            statuses = [int(s) for s in operation.get("responses", {}) if str(s).isdigit() and 200 <= int(s) < 300]
            cases.append(APICase(id=f"openapi_{len(cases)+1}", url=base.rstrip("/")+path,
                                 method=method.upper(), expected_status=min(statuses) if statuses else 200,
                                 requires_auth=bool(operation.get("security", spec.get("security")))))
            if len(cases) >= 20:
                skipped.append("OpenAPI import is limited to 20 read-only operations")
                return cases, skipped
    return cases, skipped


def validate_request(body):
    target = validate_url(body.target)
    if body.assessment_type == 'browser' and (body.api_cases or body.openapi or body.access_rules):
        raise ValueError('Browser assessment does not run API expectations, specifications or API access rules. Choose Combined assessment for both.')
    if body.assessment_type == 'api':
        if body.journeys or body.allow_writes or body.screenshots or body.traces:
            raise ValueError('API assessment does not run browser journeys, write workflows, screenshots or browser traces.')
        if any(identity.login_url for identity in body.identities):
            raise ValueError('Use bearer-token/header identities for API assessment. Browser form login requires Combined assessment.')
    from urllib.parse import urlsplit
    if any(urlsplit(u).path not in {"", "/"} or urlsplit(u).query or urlsplit(u).fragment
           for u in body.allowed_origins):
        raise ValueError("Additional origins must contain only scheme, host and optional port, without paths or queries.")
    scopes = list(dict.fromkeys([canonical_origin(target)] + [canonical_origin(u) for u in body.allowed_origins]))
    cases = list(body.api_cases)
    notes = []
    if body.openapi:
        if len(json.dumps(body.openapi)) > 500000:
            raise ValueError("OpenAPI input is limited to 500 KB.")
        if any(not ref.startswith('#') for ref in schema_refs(body.openapi)):
            raise ValueError('Bundle the OpenAPI specification locally; remote references are disabled.')
        from urllib.parse import urljoin
        servers = body.openapi.get("servers") or []
        server = servers[0].get("url", "") if servers else canonical_origin(target)
        if "{" in server:
            raise ValueError("Use a concrete OpenAPI server URL instead of server variables.")
        base = validate_url(urljoin(target, server))
        imported, notes = import_openapi(body.openapi, base)
        cases.extend(imported)
    if len(cases) > 20 or len({c.id for c in cases}) != len(cases):
        raise ValueError("Provide at most 20 API tests with unique IDs.")
    if not body.cloud_consent:
        raise ValueError("Confirm that selected redacted observations may be sent to OCI.")
    for case in cases:
        case.url = validate_url(case.url)
        if canonical_origin(case.url) not in scopes:
            raise ValueError(f"API test {case.id} is outside the explicitly allowed origins.")
        if case.method not in {"GET", "HEAD", "OPTIONS"} and not body.allow_writes:
            raise ValueError("Explicitly allow declared write requests before using POST/PUT/PATCH/DELETE.")
        if case.method not in {'GET','HEAD','OPTIONS'}:
            raise ValueError('Configure writes as disposable form journeys with cleanup, rather than standalone API cases.')
        if len(json.dumps(case.body)) > 64000:
            raise ValueError("API request bodies are limited to 64 KB.")
        if case.json_schema:
            from jsonschema import validators
            validators.validator_for(case.json_schema).check_schema(case.json_schema)
            if any(not ref.startswith("#") for ref in schema_refs(case.json_schema)):
                raise ValueError("JSON schemas may use local references only.")
    headers = {k: v.get_secret_value() for k, v in body.headers.items()}
    forbidden = {"host", "content-length", "connection", "proxy-authorization", "transfer-encoding", "x-vapt-assessment"}
    if any(k.lower() in forbidden or any(c in k+v for c in "\r\n") for k, v in headers.items()):
        raise ValueError("Custom headers contain a reserved name or newline.")
    identities = {'anonymous'} | {i.id for i in body.identities}
    if len(identities) != len(body.identities)+1 or any(i.id=='configured' for i in body.identities):
        raise ValueError('Identity IDs must be unique and cannot be anonymous or configured.')
    def scoped(url):
        if canonical_origin(url.replace('{resource_id}', '1')) not in scopes:
            raise ValueError('A journey, login, rule or cleanup URL is outside scope.')
    for identity in body.identities:
        if any(v.get_secret_value() and v.get_secret_value() in identity.id for v in identity.fields.values()):
            raise ValueError('Use identity aliases distinct from login values, for example owner and other-user.')
        values = {k:v.get_secret_value() for k,v in identity.headers.items()}
        if len(json.dumps(values))+len(json.dumps({k:v.get_secret_value() for k,v in identity.fields.items()}))>64000:
            raise ValueError('Identity configuration is limited to 64 KB.')
        for destination in identity.credential_origins:
            scoped(destination)
            if urlsplit(destination).path not in {'','/'} or urlsplit(destination).query:
                raise ValueError('Credential destinations must be origins, without paths or queries.')
        if any(k.lower() in forbidden or any(c in k+v for c in '\r\n') for k,v in values.items()):
            raise ValueError('Identity headers contain a reserved name or newline.')
        if identity.login_url:
            scoped(identity.login_url)
            if not identity.submit or not identity.success_selector or not identity.login_requests:
                raise ValueError('Login needs a submit selector, success selector and exact permitted login requests.')
        elif identity.fields or identity.login_requests:
            raise ValueError('Login fields and requests require a login URL.')
        for request in identity.login_requests:
            scoped(request.url)
    journey_ids = {j.id for j in body.journeys}
    if len(journey_ids) != len(body.journeys):
        raise ValueError('Journey IDs must be unique.')
    for journey in body.journeys:
        scoped(journey.url)
        if journey.identity not in identities:
            raise ValueError('Journey identity is unknown.')
        if journey.writes and not (body.allow_writes and journey.disposable_data and journey.cleanup):
            raise ValueError('Write journeys require approval, disposable data and executable cleanup steps.')
        if len(json.dumps(journey.model_dump()))>64000:
            raise ValueError('A journey is limited to 64 KB.')
        if any(c.method not in {'GET','HEAD','OPTIONS'} for c in journey.cleanup) and not body.allow_writes:
            raise ValueError('Cleanup writes also require explicit write approval.')
        if any('{resource_id}' in c.url for c in journey.cleanup) and not journey.capture_url:
            raise ValueError('Resource cleanup placeholders require an exact capture URL.')
        for request in journey.writes:
            scoped(request.url)
        if journey.capture_url:
            scoped(journey.capture_url)
        for case in journey.cleanup:
            scoped(case.url)
    if len({r.id for r in body.access_rules})!=len(body.access_rules):
        raise ValueError('Access rule IDs must be unique.')
    for rule in body.access_rules:
        scoped(rule.url)
        if not ({rule.owner} | set(rule.allowed) | set(rule.denied)).issubset(identities):
            raise ValueError('Access rule refers to an unknown identity.')
        if set(rule.allowed) & set(rule.denied) or rule.owner in rule.denied:
            raise ValueError('Access rules contain conflicting expectations.')
        if rule.prerequisite and rule.prerequisite not in journey_ids:
            raise ValueError('Access rule prerequisite is unknown.')
        if '{resource_id}' in rule.url and not rule.prerequisite:
            raise ValueError('A resource placeholder requires a prerequisite journey.')
        if not rule.denied_statuses or any(s not in {401,403,404} for s in rule.denied_statuses):
            raise ValueError('Denied access statuses must be chosen from 401, 403 and 404.')
    if any(not p.startswith('/') or p == '/' for p in body.excluded_paths):
        raise ValueError('Excluded paths must start with / and cannot exclude the whole target.')
    return target, scopes, cases, notes, headers


def schema_refs(value):
    if isinstance(value, dict):
        for key in ("$ref", "$dynamicRef"):
            if key in value:
                yield str(value[key])
        for child in value.values():
            yield from schema_refs(child)
    elif isinstance(value, list):
        for child in value:
            yield from schema_refs(child)
