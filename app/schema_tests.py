"""Schema generation stays offline; every generated request uses our executor."""
import copy
from urllib.parse import urlencode

from hypothesis import HealthCheck, given, settings
import schemathesis

from app.contracts import canonical_origin, schema_refs


def generate_cases(spec, base_url, examples):
    if not spec or not examples:
        return [], []
    if any(not ref.startswith('#') for ref in schema_refs(spec)):
        return [], ['Remote schema references are disabled; supply a bundled specification.']
    # No Schemathesis transports or auth hooks are invoked. Generating data must
    # never bypass our scope, identity, request or write policies.
    safe = copy.deepcopy(spec)
    safe['servers'] = [{'url':base_url}]
    schema = schemathesis.openapi.from_dict(safe)
    generated, notes = [], []
    for operation_result in schema.get_all_operations():
        operation = operation_result.ok()
        if operation is None:
            notes.append('An unsupported schema operation was skipped.')
            continue
        method = operation.method.upper()
        if method not in {'GET','HEAD','OPTIONS'}:
            notes.append(f'{method} {operation.path}: generated writes require a configured journey; skipped.')
            continue
        collected = []
        try:
            @settings(max_examples=examples,deadline=None,database=None,
                      suppress_health_check=[HealthCheck.too_slow,HealthCheck.filter_too_much])
            @given(case=operation.as_strategy())
            def collect(case):
                path = case.formatted_path
                url = base_url.rstrip('/')+'/'+path.lstrip('/')
                if case.query:
                    url += '?'+urlencode(case.query,doseq=True)
                if len(url)>4000 or canonical_origin(url)!=canonical_origin(base_url):
                    return
                responses = operation.definition.raw.get('responses',{})
                statuses = [int(k) for k in responses if str(k).isdigit()]
                response_schemas = {}
                for status,response in responses.items():
                    document = response.get('content',{}).get('application/json',{}).get('schema')
                    if document:
                        response_schemas[str(status)] = {**document,'components':safe.get('components',{})}
                collected.append({'url':url,'method':method,'expected':statuses or None,
                                  'schema':None,'response_schemas':response_schemas,
                                  'source':'OpenAPI + Schemathesis positive generation'})
            collect()
            generated.extend(collected[:examples])
        except Exception:
            notes.append(f'{method} {operation.path}: input generation unsupported; no request sent.')
        if len(generated)>=30:
            notes.append('Schema generation capped at 30 read-only examples.')
            break
    return generated[:30], notes
