#!/usr/bin/env python3
"""Keep lifecycle, cleanup and deadline evidence separate from native exit."""
import json
from pathlib import Path


def analyze(root):
    manifest = json.loads((root / 'manifest.json').read_text())
    evidence = {}
    for name, metadata in manifest['cases'].items():
        directory = root / name
        result = json.loads((directory / 'results.json').read_text())
        trace = [json.loads(line) for line in (directory / 'relay.jsonl').read_text().splitlines()]
        drops = [event for event in trace if event['stage'] == 'relay_drop']
        previous_active = None
        original = None
        phases = []
        for phase in result['phases']:
            state = phase['state']
            failed = 'failure' in phase['name']
            marker_correct = state['status'] == ('failed' if failed else 'active')
            marker_correct &= bool(state['error']) if failed else state['active'] == state['desired']
            if failed:
                marker_correct &= state['active'] == previous_active
            previous_active = state['active']
            original = original or phase['old_peer_source']
            phases.append({'name': phase['name'], 'revision_marker_correct': marker_correct,
                'peer_confirmed_before_marker': phase['start_ns'] <= phase['peer_receipt_ns'] <= phase['activation_observed_ns'] <= phase['end_ns'],
                'old_association_retained': phase['old_peer_source'] == original,
                'held_reply_received': phase['held_reply_received'],
                'fresh_association_differs_from_original': phase['new_peer_source'] != original,
                'window_drops': sum(phase['peer_receipt_ns'] <= drop['time_ns'] <= phase['activation_observed_ns'] for drop in drops)})
        assert len(phases) == 4, (name, 'incomplete phases')
        assert all(all(phase[key] for key in ['revision_marker_correct', 'peer_confirmed_before_marker',
            'old_association_retained', 'held_reply_received', 'fresh_association_differs_from_original']) for phase in phases), name
        resource_keys = ['queue_dropped', 'socket_errors', 'admission_dropped', 'trace_dropped']
        assert all(result['relay'][key] == 0 for key in resource_keys), name
        evidence[name] = {'native_exit': metadata['native_exit'], 'native_success': result['success'],
            'cleanup_passed': result['cleanup_passed'], 'lifecycle_passed': result['lifecycle_passed'],
            'strict_deadlines_passed': result['strict_deadlines_passed'],
            'released_upstreams': len(result['released_peer_upstreams']),
            'unreleased_upstreams': result['unreleased_peer_upstreams'],
            'traffic': result['traffic'], 'fresh_timeouts': result['fresh_timeouts'],
            'setup_timeouts': result['setup_timeouts'], 'held_timeouts': result['held_timeouts'],
            'phases': phases, 'relay_client_sources': result['relay']['upstream_sockets'],
            'relay_drops': result['relay']['up_dropped'] + result['relay']['down_dropped']}
    return evidence


if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    evidence = analyze(root)
    (root / 'evidence.json').write_text(json.dumps(evidence, indent=2) + '\n')
    for name, case in evidence.items():
        print(name, case['traffic'], case['released_upstreams'], [phase['window_drops'] for phase in case['phases']])
