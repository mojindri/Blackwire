"""Audit real reload, topology, admission traces and retained traffic failures."""
import csv
import json
from pathlib import Path

root = Path(__file__).resolve().parent
metrics = []
for run in json.loads((root / 'runs.json').read_text()):
    cases = [json.loads(line) for line in (root / run['name'] / 'results.jsonl').read_text().splitlines()]
    assert len(cases) == 4, run['name']
    for row in cases:
        context = (run['name'], row['profile'])
        admission_limit = run['max_in_flight']
        assert not row.get('error'), context
        assert row['flows'] == 32 and row['sent'] == 256 and row['max_in_flight'] == admission_limit, context
        assert row['application_reload'] and row['deadline_includes_admission'], context
        assert row['submission_order'] == run['order'], context
        evidence = row['application_reload_evidence']
        assert evidence['api'] == 'ReloadState::apply' and evidence['invalid_reload_rejected'], context
        assert evidence['route_after_rejection'] == evidence['prepared_route_after_reload'] == 'old', context
        assert evidence['new_route_after_reload'] == 'new' and not evidence['requires_instance_handover'], context
        assert row['cancelled_setup_released'], context
        assert row['new_udp_sockets'] == row['relay']['upstream_sockets'] == 4, context
        assert row['warmup_failures'] == row['send_errors'] == 0, context
        assert row['udp_flow_sockets_released'] and row['remote_tuic_socket_released'], context
        assert not row['relay_errors'], context
        for key in ('admission_dropped', 'queue_dropped', 'socket_errors', 'trace_dropped'):
            assert row['relay'][key] == 0, (context, key)
        assert row['diagnostic_counters']['pool_wire_tx'] == row['diagnostic_counters']['pool_quic_tx_frames'], context
        counts = row['measured_received_by_flow']
        rounds = row['measured_received_by_round_and_flow']
        assert len(counts) == 32 and len(rounds) == 8, context
        assert all(len(part) == 32 and set(part) <= {0, 1} for part in rounds), context
        assert [sum(part[index] for part in rounds) for index in range(32)] == counts, context
        assert sum(counts) == row['received'] and row['failed'] + row['received'] == 256, context
        assert row['recovery_sent'] == 128 and row['recovery_payload_bytes'] == 4096, context
        assert sum(row['recovery_round_received']) + row['recovery_failures'] == 128, context
        loss = row['profile'].endswith('-loss')
        assert row['sustained_loss'] == loss and row['post_loss_recovery_sent'] == (32 if loss else 0), context
        if not loss:
            assert row['relay']['up_dropped'] == row['relay']['down_dropped'] == 0, context
        expected_failure = (not row['survivor_ok'] or row['recovery_failures'] != 0
            or row['post_loss_recovery_failures'] != 0 or (not loss and row['received'] != 256)
            or not row['pinned_route_after_reload_ok'] or not row['handover_old_lease_ok'])
        assert bool(row['exit_code']) == expected_failure, context
        events = [json.loads(line[len('BW_CLIENT '):]) for line in row['diagnostics'].splitlines()
                  if line.startswith('BW_CLIENT ')]
        measured = []
        for event in events:
            if event['bytes'] != 4096 or len(event['tag']) != 16:
                continue
            tag = bytes.fromhex(event['tag'])
            index, round_ = int.from_bytes(tag[:4], 'big'), int.from_bytes(tag[4:], 'big')
            if index < 32 and round_ < 8:
                measured.append(dict(event, flow=index, round=round_))
        states = {}
        admissions = [[] for _ in range(8)]
        active = set()
        observed_max_active = 0
        for event in sorted(measured, key=lambda item: item['time_ns']):
            key = (event['flow'], event['round'])
            state = states.setdefault(key, {})
            if event['stage'] in ('admission_start', 'admission_acquired', 'admission_timeout', 'send_accepted', 'reply_received'):
                assert event['stage'] not in state, (context, key, event['stage'])
                state[event['stage']] = event['time_ns']
            if event['stage'] == 'admission_acquired':
                admissions[event['round']].append(event['flow'])
                assert key not in active, context
                active.add(key)
                observed_max_active = max(observed_max_active, len(active))
                assert len(active) <= admission_limit, context
            elif event['stage'] in ('reply_received', 'exchange_timeout_or_error'):
                active.discard(key)
        assert not active, context
        assert len(states) == 256 and all('admission_start' in state for state in states.values()), context
        assert sum('reply_received' in state for state in states.values()) == row['received'], context
        assert all('admission_acquired' in state and 'send_accepted' in state for state in states.values()
                   if 'reply_received' in state), context
        for (index, round_), state in states.items():
            assert int('reply_received' in state) == rounds[round_][index], (context, index, round_)
            if 'reply_received' in state:
                assert 0 <= state['reply_received'] - state['admission_start'] <= 1_005_000_000, context
        acquired = [sum(index // 16 == cohort and 'admission_acquired' in state
                    for (index, _), state in states.items()) for cohort in (0, 1)]
        queue_timeouts = [sum(index // 16 == cohort and 'admission_timeout' in state
                         for (index, _), state in states.items()) for cohort in (0, 1)]
        first = [sum(index // 16 == cohort for group in admissions for index in group[:admission_limit]) for cohort in (0, 1)]
        assert all(len(group) >= admission_limit for group in admissions), context
        denominator = 32 * sum(count * count for count in counts)
        fairness = sum(counts) ** 2 / denominator if denominator else 0
        artifact = root / run['name'] / f"admission-{row['profile']}.jsonl"
        artifact.write_text(''.join(json.dumps(event, sort_keys=True) + '\n' for event in measured))
        metrics.append(dict(run=run['name'], peer=run['peer'], order=run['order'], profile=row['profile'],
            received=row['received'], old_received=sum(counts[:16]), new_received=sum(counts[16:]),
            pinned_fullsize_reply=row['pinned_route_after_reload_ok'], old_fullsize_reply=row['handover_old_lease_ok'],
            old_acquired=acquired[0], new_acquired=acquired[1], old_queue_timeouts=queue_timeouts[0],
            new_queue_timeouts=queue_timeouts[1], first_group_old=first[0], first_group_new=first[1],
            observed_max_active=observed_max_active, admission_limit=admission_limit,
            reply_distribution_index=fairness, min_flow_replies=min(counts), max_flow_replies=max(counts),
            goodput_KiB_s=row['received'] * 4 * 1000 / row['traffic_ms'], p95_ms=row['latency_p95_ms'],
            recovery=row['recovery_round_received'], post_loss_received=32-row['post_loss_recovery_failures'] if loss else None,
            exit=row['exit_code']))
(root / 'metrics.json').write_text(json.dumps(metrics, indent=2) + '\n')
with (root / 'metrics.csv').open('w') as stream:
    writer = csv.DictWriter(stream, fieldnames=list(metrics[0]))
    writer.writeheader()
    writer.writerows(metrics)
print(f'{len(metrics)} reload/topology/admission audits passed; {sum(bool(row["exit"]) for row in metrics)} traffic/recovery failures retained')
for row in metrics:
    if row['profile'].startswith('delay-jitter'):
        print(row)
