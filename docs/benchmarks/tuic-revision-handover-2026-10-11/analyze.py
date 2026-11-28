#!/usr/bin/env python3
"""Audit observed revision boundaries separately from native overall failures."""
import json
from pathlib import Path


def analyze(root):
    cases = {}
    for directory in sorted(root.iterdir()):
        if not directory.is_dir():
            continue
        path = directory / 'results.json'
        if not path.exists():
            cases[directory.name] = {'result_missing': True}
            continue
        result = json.loads(path.read_text())
        trace = [json.loads(line) for line in (directory / 'relay.jsonl').read_text().splitlines()]
        drops = [event for event in trace if event['stage'] == 'relay_drop']
        phases = []
        previous_active = None
        old_source = None
        for phase in result['phases']:
            state = phase['state']
            failed = 'failure' in phase['name']
            marker_ok = state['status'] == ('failed' if failed else 'active')
            marker_ok &= bool(state['error']) if failed else state['active'] == state['desired']
            if failed and previous_active is not None:
                marker_ok &= state['active'] == previous_active
            previous_active = state['active']
            if old_source is None:
                old_source = phase['old_peer_source']
            receipt_before_marker = phase['start_ns'] <= phase['peer_receipt_ns'] <= phase['activation_observed_ns'] <= phase['end_ns']
            window_drops = sum(phase['peer_receipt_ns'] <= event['time_ns'] <= phase['activation_observed_ns'] for event in drops)
            phases.append({'name': phase['name'], 'revision_marker_correct': marker_ok,
                'peer_receipt_before_activation_observation': receipt_before_marker,
                'drops_between_receipt_and_activation_observation': window_drops,
                'old_association_retained': phase['old_peer_source'] == old_source,
                'fresh_association_differs_from_original': phase['new_peer_source'] != old_source,
                'held_reply_received': phase.get('held_reply_received', True)})
        cases[directory.name] = {'native_success': result['success'], 'native_error': result.get('error'),
            'traffic': result['traffic'], 'phases': phases,
            'relay_resource_errors': {key: result.get('relay', {}).get(key) for key in
                ['queue_dropped', 'socket_errors', 'admission_dropped', 'trace_dropped']},
            'unreleased_peer_upstreams': result.get('unreleased_peer_upstreams'),
            'strict_deadlines_passed': result.get('strict_deadlines_passed')}
    return cases


if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    evidence = analyze(root)
    (root / 'evidence.json').write_text(json.dumps(evidence, indent=2) + '\n')
    for name, case in evidence.items():
        print(name, len(case.get('phases', [])), case.get('native_error', 'result missing'))
