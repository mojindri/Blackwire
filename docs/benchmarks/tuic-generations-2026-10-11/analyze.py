"""Audit topology/resources independently of traffic success and retain metrics."""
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
        assert not row.get('error'), context
        assert row['flows'] == 32 and row['sent'] == 256, context
        assert row['max_in_flight'] == 4 and row['deadline_includes_admission'], context
        assert row['handler_handover'] == run['handover'], context
        assert row['new_udp_sockets'] == run['expected_connections'], context
        assert row['relay']['upstream_sockets'] == run['expected_connections'], context
        assert row['warmup_failures'] == 0 and row['send_errors'] == 0, context
        assert row['udp_flow_sockets_released'] and row['remote_tuic_socket_released'], context
        assert not row['relay_errors'], context
        for key in ('admission_dropped', 'queue_dropped', 'socket_errors', 'trace_dropped'):
            assert row['relay'][key] == 0, (context, key)
        assert len(row['measured_received_by_flow']) == 32, context
        assert sum(row['measured_received_by_flow']) == row['received'], context
        assert row['recovery_sent'] == 128 and row['recovery_payload_bytes'] == 4096, context
        assert len(row['recovery_round_received']) == 4, context
        assert sum(row['recovery_round_received']) + row['recovery_failures'] == 128, context
        counters = row['diagnostic_counters']
        assert counters['pool_wire_tx'] == counters['pool_quic_tx_frames'], context
        if run['handover']:
            assert row['old_handler_measured_flows'] == row['replacement_handler_measured_flows'] == 16, context
            assert row['cancelled_setup_released'] and row['handover_old_lease_ok'], context
        loss = row['profile'].endswith('-loss')
        assert row['sustained_loss'] == loss, context
        assert row['post_loss_recovery_sent'] == (32 if loss else 0), context
        if not loss:
            assert row['relay']['up_dropped'] == row['relay']['down_dropped'] == 0, context
        expected_failure = (not row['survivor_ok'] or row['recovery_failures'] != 0
            or row['post_loss_recovery_failures'] != 0 or (not loss and row['received'] != 256))
        assert bool(row['exit_code']) == expected_failure, context
        metrics.append(dict(run=run['name'], profile=row['profile'], connections=run['expected_connections'],
            handover=run['handover'], received=row['received'], sent=row['sent'],
            old_received=sum(row['measured_received_by_flow'][:16]) if run['handover'] else None,
            replacement_received=sum(row['measured_received_by_flow'][16:]) if run['handover'] else None,
            traffic_ms=row['traffic_ms'], goodput_KiB_s=row['received'] * 4 * 1000 / row['traffic_ms'],
            p95_ms=row['latency_p95_ms'], recovery=row['recovery_round_received'],
            post_loss_received=32-row['post_loss_recovery_failures'] if loss else None,
            survivor=row['survivor_ok'], cancelled_setup_released=row['cancelled_setup_released'],
            old_lease_after_handler_drop=row['handover_old_lease_ok'], exit=row['exit_code']))
(root / 'metrics.json').write_text(json.dumps(metrics, indent=2) + '\n')
with (root / 'metrics.csv').open('w') as stream:
    writer = csv.DictWriter(stream, fieldnames=list(metrics[0]))
    writer.writeheader()
    writer.writerows(metrics)
print(f'{len(metrics)} topology/resource/measurement audits passed; {sum(bool(row["exit"]) for row in metrics)} traffic/recovery failures retained')
for row in metrics:
    if row['profile'].startswith('delay-jitter'):
        print(row)
