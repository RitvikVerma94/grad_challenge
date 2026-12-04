"""Deterministic fairness and small, credential-free planning descriptions."""
from collections import Counter, defaultdict


def task_group(candidate):
    kind = candidate['kind']
    if kind in {'api', 'declared_api', 'generated_api'}:
        kind = 'api:' + candidate.get('case', {}).get('test_category', 'standard')
    return kind, candidate['identity']


def shortlist(ready, queue, limit=8):
    # Complete initial entry tasks first, including one entry per identity.
    seeds = [candidate for candidate in ready if candidate['priority'] == 0]
    if seeds:
        return seeds[:limit], 'Initial entry tasks before deeper exploration.'
    served = Counter()
    for candidate in queue:
        served[task_group(candidate)] += candidate.get('selected_count', 0)
    groups = defaultdict(list)
    for candidate in ready:
        groups[task_group(candidate)].append(candidate)
    minimum = min(served[group] for group in groups)
    eligible = [values for group, values in groups.items() if served[group] == minimum]
    # Age comes before fixed priority. Take one from each eligible group per round.
    rank = lambda candidate: (candidate.get('enqueued_step', 0), candidate['priority'], queue.index(candidate))
    eligible = [sorted(values, key=rank) for values in eligible]
    eligible.sort(key=lambda values: rank(values[0]))
    result = []
    while eligible and len(result) < limit:
        for values in eligible:
            if values and len(result) < limit:
                result.append(values.pop(0))
        eligible = [values for values in eligible if values]
    return result, 'Least-served task category and identity; oldest waiting tasks first.'


def describe(candidate, settings, records):
    case, step = candidate.get('case', {}), candidate.get('step') or {}
    form = next((item for item in settings['journeys'] if item['id'] == candidate.get('form_id')), {})
    rule = next((item for item in settings['access_rules'] if item['id'] == candidate.get('rule_id')), {})
    state = next((item for item in records['states'] if item['id'] == candidate.get('state_id')), {})
    return {
        'id': candidate['id'], 'kind': candidate['kind'], 'identity': candidate['identity'],
        'url': candidate.get('url') or case.get('url') or step.get('url') or form.get('url') or rule.get('url') or state.get('url'),
        'name': candidate.get('name'), 'method': case.get('method') or candidate.get('method'),
        'page_title': state.get('title'), 'state_id': candidate.get('state_id'),
        'form_id': candidate.get('form_id'), 'rule_id': candidate.get('rule_id'),
        'test_category': case.get('test_category', 'standard'), 'priority': candidate['priority'],
        'expectation_source': case.get('source') or ('configured form outcome' if form else 'configured access rule' if rule else 'observation'),
    }
