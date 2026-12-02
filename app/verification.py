"""Failure reproduction and dependency-aware bounded journey reduction."""
from app.discovery import BudgetReached


def replay_outcome(original, result):
    """A different failing check must not verify the original failure."""
    failed = [c['check'] for c in original.get('checks',[]) if not c['passed']]
    current = {c['check']:c['passed'] for c in result.get('checks',[])}
    if not failed or any(name not in current for name in failed):
        return 'inconclusive'
    return 'failed' if all(not current[name] for name in failed) else 'passed'


async def verify_and_minimise(engine, failures, attempt):
    """attempt returns failed, passed or inconclusive; it restores prerequisites.

    OCI never decides whether a failure reproduced. The same assertion does.
    """
    settings = engine.run['discovery_settings']
    # Reproduce all candidates before spending the remaining budget on reduction.
    for failure in failures:
        outcomes = []
        for index in range(settings['replay_attempts']):
            engine.policy.check(action=True)
            ident = f"{failure['id']}-replay-{index+1}"
            engine.action_id, engine.phase = ident, 'verification'
            outcome = await attempt(failure, failure['steps'])
            outcomes.append(outcome)
            engine.records.upsert('replays',ident,assertion_id=failure['id'],kind='replay',
                                  outcome=outcome,steps=failure['steps'])
            await engine.stop_trace()
        if 'failed' in outcomes and 'passed' in outcomes:
            classification = 'intermittent'
        elif outcomes and all(o=='failed' for o in outcomes):
            classification = 'reproduced'
        else:
            classification = 'inconclusive'
        failure['reproducibility'] = classification
        assertion = next(a for a in engine.records.data['assertions'] if a['id']==failure['id'])
        assertion.update(reproducibility=classification,replay_outcomes=outcomes)
        if classification != 'reproduced':
            continue
        operation = next((o for o in engine.records.data['operations'] if o['id']==failure.get('operation_id')),None)
        if operation:
            operation['verified'] = True
    for failure in failures:
        if failure.get('reproducibility')!='reproduced':
            continue
        assertion = next(a for a in engine.records.data['assertions'] if a['id']==failure['id'])
        shortest = list(failure['steps'])
        tries = 0
        index = 0
        while index < max(0,len(shortest)-1) and tries < settings['minimisation_attempts']:
            if shortest[index].get('required'):
                index += 1
                continue
            # Required form setup and identity login live outside this removable
            # journey. Replays also validate the identity and ownership baseline.
            candidate = shortest[:index]+shortest[index+1:]
            engine.policy.check(action=True)
            tries += 1
            ident = f"{failure['id']}-reduce-{tries}"
            engine.action_id,engine.phase = ident,'minimisation'
            outcome = await attempt(failure,candidate)
            engine.records.upsert('replays',ident,assertion_id=failure['id'],kind='minimisation',outcome=outcome,steps=candidate)
            await engine.stop_trace()
            if outcome=='failed':
                shortest = candidate
            else:
                index += 1
        assertion.update(minimised_steps=shortest,minimisation_attempts=tries,
                         minimisation_note='Shortest confirmed sequence found within budget; prerequisites retained separately.')
        engine.event('verification',f"{failure['id']}: reproduced; reduced {len(failure['steps'])} to {len(shortest)} journey steps.")
