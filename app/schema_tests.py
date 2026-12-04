"""Offline Schemathesis examples plus bounded, schema-checked query mutations."""
import copy
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from hypothesis import HealthCheck, given, settings
from jsonschema import Draft202012Validator
import schemathesis

from app.contracts import canonical_origin, schema_refs


def resolve(document, spec):
    """Follow bundled references only, with a bound for cycles."""
    for _ in range(15):
        if not isinstance(document, dict) or '$ref' not in document:
            return document
        reference = document['$ref']
        if not reference.startswith('#/'):
            return {}
        try:
            document = spec
            for part in reference[2:].split('/'):
                document = document[part.replace('~1', '/').replace('~0', '~')]
        except (KeyError, TypeError):
            return {}
    return {}


def response_policy(operation, spec):
    responses = operation.definition.raw.get('responses', {})
    success, rejected, schemas = [], [], {}
    for status, raw in responses.items():
        code = str(status)
        if code.isdigit() and 200 <= int(code) < 300:
            success.append(int(code))
        elif code.upper() == '2XX':
            success.extend(range(200, 300))
        if code in {'400', '422'}:
            rejected.append(int(code))
        response = resolve(raw, spec)
        document = response.get('content', {}).get('application/json', {}).get('schema')
        if document:
            schemas[code] = {**document, 'components': spec.get('components', {})}
    return success or None, rejected or None, schemas


def query_variants(case, parameters, spec, count):
    """Change one scalar query constraint at a time; never mutate credentials."""
    parts = urlsplit(case['url'])
    original = dict(parse_qsl(parts.query, keep_blank_values=True))
    result = {'boundary': [], 'negative': []}
    seen = set()

    def add(category, parameter, value, reason, missing=False):
        values = dict(original)
        if missing:
            values.pop(parameter, None)
        else:
            values[parameter] = value
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(values, doseq=True), ''))
        key = category, url
        if key in seen or len(url) > 4000 or len(result[category]) >= count:
            return
        seen.add(key)
        result[category].append({**case, 'url': url, 'test_category': category,
            'mutation': reason, 'parameter': parameter})

    for raw in parameters:
        parameter = resolve(raw, spec)
        name = parameter.get('name', '')
        if parameter.get('in') != 'query' or not name or any(word in name.lower() for word in ('token','secret','password','key','auth','session')):
            continue
        schema = dict(resolve(parameter.get('schema', {}), spec))
        if schema.get('type') not in {'integer','number','string','boolean'}:
            continue
        # OpenAPI 3.0 uses boolean exclusivity; JSON Schema uses numeric bounds.
        for exclusive, bound in [('exclusiveMinimum','minimum'), ('exclusiveMaximum','maximum')]:
            if isinstance(schema.get(exclusive), bool):
                enabled = schema.pop(exclusive)
                if enabled and bound in schema:
                    schema[exclusive] = schema.pop(bound)
        try:
            Draft202012Validator.check_schema(schema)
        except Exception:
            continue
        validator = Draft202012Validator({**schema, 'components': spec.get('components', {})})
        boundaries, invalid = [], []
        kind = schema['type']
        if parameter.get('required') and name in original:
            add('negative', name, None, 'Required query parameter omitted', missing=True)
        if schema.get('enum'):
            boundaries.extend([schema['enum'][0], schema['enum'][-1]])
            invalid.append('__outside_declared_enum__')
        if kind in {'integer','number'}:
            step = schema.get('multipleOf', 1)
            for bound, direction in [('minimum', -1), ('maximum', 1)]:
                value = schema.get(bound)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    boundaries.append(value)
                    invalid.append(value + direction * step)
            for bound, direction in [('exclusiveMinimum', 1), ('exclusiveMaximum', -1)]:
                value = schema.get(bound)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    boundaries.append(value + direction * step)
                    invalid.append(value)
            invalid.append('not-a-number')
        elif kind == 'string':
            for bound, direction in [('minLength', -1), ('maxLength', 1)]:
                size = schema.get(bound)
                if isinstance(size, int) and 0 <= size <= 256:
                    boundaries.append('x' * size)
                    if 0 <= size + direction <= 257:
                        invalid.append('x' * (size + direction))
        elif kind == 'boolean':
            invalid.append('not-a-boolean')
        for value in boundaries:
            if validator.is_valid(value):
                add('boundary', name, value, 'Value at a declared constraint boundary')
        for value in invalid:
            if not validator.is_valid(value):
                add('negative', name, value, 'Value violates a declared query constraint')
    return result


def generate_cases(spec, base_url, examples):
    if not spec or not examples:
        return [], []
    if any(not ref.startswith('#') for ref in schema_refs(spec)):
        return [], ['Remote schema references are disabled; supply a bundled specification.']
    safe = copy.deepcopy(spec)
    safe['servers'] = [{'url': base_url}]
    # Generation never invokes a Schemathesis transport, auth hook or remote loader.
    schema = schemathesis.openapi.from_dict(safe)
    generated, notes = [], []
    for operation_result in schema.get_all_operations():
        operation = operation_result.ok()
        if operation is None:
            notes.append('An unsupported schema operation was skipped.')
            continue
        method = operation.method.upper()
        if method not in {'GET','HEAD','OPTIONS'}:
            notes.append(f'{method} {operation.path}: generated writes are not enabled; skipped.')
            continue
        collected = []
        try:
            expected, rejected, response_schemas = response_policy(operation, safe)

            @settings(max_examples=examples, deadline=None, database=None,
                      suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])
            @given(case=operation.as_strategy(generation_mode=schemathesis.GenerationMode.POSITIVE))
            def collect(case):
                url = base_url.rstrip('/') + '/' + case.formatted_path.lstrip('/')
                if case.query:
                    url += '?' + urlencode(case.query, doseq=True)
                if len(url) <= 4000 and canonical_origin(url) == canonical_origin(base_url):
                    collected.append({'url': url, 'method': method, 'expected': expected,
                        'schema': None, 'response_schemas': response_schemas,
                        'test_category': 'positive', 'source': 'OpenAPI + Schemathesis positive generation'})
            collect()
            generated.extend(collected[:examples])
            if collected:
                path_item = resolve(safe.get('paths', {}).get(operation.path, {}), safe)
                parameters = path_item.get('parameters', []) + operation.definition.raw.get('parameters', [])
                variants = query_variants(collected[0], parameters, safe, examples)
                for case in variants['boundary']:
                    case['source'] = 'OpenAPI + Schemathesis baseline / boundary query'
                generated.extend(variants['boundary'])
                for case in variants['negative']:
                    case.update(expected=rejected, source='OpenAPI + Schemathesis baseline / negative query mutation',
                        expectation_note=None if rejected else 'No explicit 400/422 rejection contract; input rejection remains inconclusive.')
                    generated.append(case)
        except Exception:
            notes.append(f'{method} {operation.path}: unsupported input generation was skipped.')
        if len(generated) >= 30:
            notes.append('Schema generation capped at 30 total read-only examples across all categories.')
            break
    return generated[:30], notes
