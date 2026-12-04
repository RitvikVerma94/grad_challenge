"""Persistent discovery records and one policy shared by every executor."""
import hashlib
import json
import time
from urllib.parse import urlsplit

from app.mcp_tools import AssessmentError


def stable_id(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:20]


def value_shape(value, depth=0):
    """Describe observed data without retaining its values or claiming a schema."""
    if depth>=3:
        return type(value).__name__
    if isinstance(value,dict):
        return {str(k)[:80]:value_shape(v,depth+1) for k,v in list(value.items())[:30]}
    if isinstance(value,list):
        return {'array_item':value_shape(value[0],depth+1) if value else 'unknown'}
    return type(value).__name__


class BudgetReached(AssessmentError):
    pass


class Policy:
    def __init__(self, run):
        self.run = run
        self.started = time.monotonic()
        self.actions = 0
        self.requests = 0
        self.cleanup_requests = 0
        self.cleaning = False

    def check(self, url=None, action=False, request=False):
        if url:
            from urllib.parse import unquote
            from posixpath import normpath
            path = normpath(unquote(urlsplit(url).path)).rstrip('/').lower()
            for excluded in self.run['discovery_settings']['excluded_paths']:
                if path == excluded.rstrip('/').lower() or path.startswith(excluded.rstrip('/').lower()+'/'):
                    raise AssessmentError('Excluded path blocked by policy.')
        if self.cleaning:
            if request:
                if self.requests < min(self.run['limits']['requests'],180) and time.monotonic()-self.started < self.run['limits']['seconds']-5:
                    self.requests += 1
                else:
                    if self.cleanup_requests >= 10:
                        raise BudgetReached('Reserved cleanup request budget reached.')
                    self.cleanup_requests += 1
            return
        if time.monotonic()-self.started >= self.run['limits']['seconds']-5:
            raise BudgetReached('Time budget reached; stopping new work and reserving cleanup time.')
        if request:
            # Keep headroom for bounded cleanup and ZAP history correlation.
            ceiling = min(self.run['limits']['requests'], 180)
            if self.requests >= ceiling:
                raise BudgetReached('HTTP request budget reached.')
            self.requests += 1
        if action:
            if self.actions >= self.run['limits']['actions']:
                raise BudgetReached('Action budget reached.')
            self.actions += 1


class DiscoveryStore:
    def __init__(self, run, secrets, event):
        self.run, self.secrets, self.event = run, secrets, event
        self.data = run['discovery_data']

    def upsert(self, collection, ident, **values):
        from app.core import redact
        item = next((x for x in self.data[collection] if x['id'] == ident), None)
        if item is None:
            item = {'id': ident}
            self.data[collection].append(item)
        item.update(redact(values, self.secrets))
        return item

    def enqueue(self, candidate):
        ident = candidate['id']
        if any(x['id'] == ident for x in self.data['queue']):
            return
        if len(self.data['queue']) >= 1000:
            return
        self.data['queue'].append({**candidate, 'status': 'unexplored',
            'enqueued_step': self.run.get('ai', {}).get('calls', 0), 'selected_count': 0})

    def inventory(self, identity, method, url, status, content_type, action_id, phase, body=None):
        from app.core import redact
        operation = self.register_operation(method,url,'browser/API network')
        operation['observed'] = True
        sample = {'identity': identity, 'url': url, 'status': status, 'content_type': content_type}
        if sample not in operation['samples'] and len(operation['samples']) < 30:
            operation['samples'].append(redact(sample,self.secrets))
        association = {'action_id': action_id, 'phase': phase, 'confidence': 'observed during action; causation unproven'}
        if phase in {'baseline','login','restore'}:
            association['confidence'] = 'background or prerequisite traffic'
        if association not in operation['correlations'] and len(operation['correlations']) < 50:
            operation['correlations'].append(association)
        if any(c['phase']=='baseline' for c in operation['correlations']):
            operation['background_candidate'] = True
        self.event('inventory', f'{method} {redact(url,self.secrets)} observed as {identity}.')
        return operation

    def register_operation(self, method, url, source):
        from urllib.parse import urlunsplit, parse_qsl
        import re
        parts = urlsplit(url)
        path = re.sub(r'/[0-9]+(?=/|$)', '/{id}', parts.path)
        path = re.sub(r'/[0-9a-fA-F-]{32,36}(?=/|$)', '/{id}', path)
        path = re.sub(r'\{[^}]+\}', '{id}', path)
        ident = stable_id(method, parts.scheme, parts.netloc, path)
        operation = next((x for x in self.data['operations'] if x['id'] == ident), None)
        if operation is None:
            operation = self.upsert('operations', ident, method=method,
                path=urlunsplit((parts.scheme,parts.netloc,path,'','')), discovered=True, observed=False,
                tested=False, verified=False, failed=False, blocked=False, unexplored=True,
                expectation_source='No complete contract inferred from discovery', sources=[],samples=[],correlations=[])
        operation['query_parameters'] = sorted(set(operation.get('query_parameters',[])) | {k for k,v in parse_qsl(parts.query,keep_blank_values=True)})
        if source not in operation['sources']:
            operation['sources'].append(source)
        return operation

    def coverage(self):
        operations = self.data['operations']
        return {key:sum(bool(o.get(key)) for o in operations) for key in
                ('discovered','observed','tested','verified','failed','blocked','unexplored')} | {
                    'states':len(self.data['states']),
                    'queued':sum(c['status']=='unexplored' for c in self.data['queue'])}
