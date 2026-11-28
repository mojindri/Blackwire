"""Audit retained lifecycle evidence without converting traffic failures to passes."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def inventory(raw):
    result, process, name = {}, None, None
    for line in raw.splitlines():
        if line.startswith('p'):
            process, name = int(line[1:]), None
        elif line.startswith('c'):
            name = line[1:]
            result.setdefault(name, set())
        elif line.startswith('n'):
            assert process is not None and name is not None
            result[name].add(int(line[1:].split('->')[0].rsplit(':', 1)[1]))
    return result


def main():
    manifest = json.loads((ROOT / 'manifest.json').read_text())
    for name, digest in manifest['source_sha256'].items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest
    summary = []
    for case in manifest['cases']:
        folder = ROOT / case['name']
        data = json.loads((folder / 'results.json').read_text())
        assert case['native_exit'] == 1 and not data['success'] and data['error']
        if not case['measured']:
            assert not data['phases'] and 'active_retirement' not in data
            summary.append(dict(case=case['name'], excluded='MySQL startup EOF', native_exit=1))
            continue
        phases = data['phases']
        assert [p['name'] for p in phases] == ['replacement', 'bind-failure', 'service-failure', 'initial']
        assert len({tuple(p['old_peer_source']) for p in phases}) == 1
        for p in phases:
            assert p['start_ns'] <= p['peer_receipt_ns'] <= p['activation_observed_ns'] <= p['end_ns']
            assert p['held_reply_bytes'] == 4096
            state = p['state']
            if p['name'] in ('replacement', 'initial'):
                assert state['status'] == 'active' and state['desired'] == state['active']
            else:
                assert state['status'] == 'failed' and state['active'] == phases[0]['state']['active']
                assert state['desired'] != state['active'] and state['error']
        a = data['active_retirement']
        assert a['armed'] and phases[-1]['end_ns'] < a['start_ns'] < a['end_ns']
        retired = {tuple(source) for source in a['retired_clients']}
        assert len(retired) == 3 and not a['remaining_local_ports'] and not a['forced_drops_remaining']
        before, after = inventory(a['before_process_udp']), inventory(a['after_process_udp'])
        ports = {source[1] for source in retired}
        assert ports <= before['blackwire'] and not ports & after['blackwire']
        assert len(after['blackwire']) == 1 and after['blackwire'] <= before['blackwire']
        assert len(a['released_peer_upstreams']) + len(a['pending_peer_upstreams']) == 11
        assert bool(a['pending_peer_upstreams']) == (not data['active_retirement_passed'])
        trace = [json.loads(line) for line in (folder / 'relay.jsonl').read_text().splitlines()]
        drops = [e for e in trace if e['stage'] == 'relay_drop' and e['phase'] == 'active-retirement']
        assert len(drops) == a['window_drops'] > 0
        assert all(a['start_ns'] <= e['time_ns'] <= a['end_ns'] for e in drops)
        forced = [e for e in drops if e.get('forced_retirement')]
        if data['force_retirement_drops']:
            assert len(forced) == 6
            assert {(tuple(e['source']), e['direction']) for e in forced} == {(source, direction) for source in retired for direction in ('up', 'down')}
            forwarded = {(e['direction'], e['ordinal']) for e in trace if e['stage'] == 'relay_forward'}
            assert not {(e['direction'], e['ordinal']) for e in forced} & forwarded
        else:
            assert not forced
        assert not any(data['relay'][key] for key in ('queue_dropped', 'socket_errors', 'admission_dropped', 'trace_dropped'))
        assert data['relay']['upstream_sockets'] == 4
        assert 'surviving current flow recovers full-size after active-loss retirement' in data['checks']
        assert any('00000000fffffffe' in item['tags'] for item in data['echo_source_tags'])
        assert len(data['released_peer_upstreams']) + len(data['unreleased_peer_upstreams']) == 12
        assert data['cleanup_passed'] == (not data['unreleased_peer_upstreams'])
        assert not data['strict_deadlines_passed'] and data['traffic']['missed'] > 0
        summary.append(dict(case=case['name'], released_retired_peer_ports=len(a['released_peer_upstreams']), released_local_endpoints=3,
                            retirement_drops=len(drops), forced_drops=len(forced), held_replies=sum(p['held_reply_received'] for p in phases),
                            traffic=data['traffic'], cleanup_passed=data['cleanup_passed'], lifecycle_passed=data['lifecycle_passed'],
                            strict_deadlines_passed=False, native_exit=1))
    (ROOT / 'audit.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
