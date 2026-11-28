"""Extract sweep metrics without discarding failed traffic or lifecycle gates."""
import csv
import json
from pathlib import Path

root = Path(__file__).resolve().parent
runs = json.loads((root / 'runs.json').read_text())
records = []
violations = []
for run in runs:
    rows = [json.loads(line) for line in (root / run['name'] / 'results.jsonl').read_text().splitlines()]
    if len(rows) != 4:
        violations.append([run['name'], 'case_count', len(rows)])
    for row in rows:
        peer = row['peer_trace']
        loss = peer['loss'].get('1-RTT', {})
        timing = peer['reply_timing']
        gates = {
            **{key: row[key] == 0 for key in ('warmup_failures', 'recovery_failures', 'send_errors', 'frame_transmission_gap')},
            **{key: bool(row[key]) for key in ('survivor_ok', 'remote_tuic_socket_released', 'udp_flow_sockets_released', 'deadline_includes_send')},
            'relay_errors': not row['relay_errors'],
            'relay_resources': all(row['relay'][key] == 0 for key in ('admission_dropped', 'queue_dropped', 'socket_errors', 'trace_dropped')),
            'cipher_matches': row['socket_packets']['relay_unmatched'] == row['relay']['up_dropped'],
            'packet_spacing': row['socket_packets']['min_interval_ms'] >= run['packet_spacing_ms'],
            'flow_count': row['flows'] == row['max_in_flight'] == run['flows'],
            'sent_count': row['sent'] == run['flows'] * 8,
        }
        violations.extend([run['name'], row['profile'], key] for key, passed in gates.items() if not passed)
        records.append(dict(
            run=run['name'], policy=run['peer_policy'], spacing_ms=run['packet_spacing_ms'], flows=run['flows'],
            profile=row['profile'], received=row['received'], sent=row['sent'], exit=row['exit_code'],
            timely_kib_s=round(row['received'] * row['payload_bytes'] / 1024 * 1000 / row['traffic_ms'], 3),
            traffic_ms=round(row['traffic_ms'], 3), p95_ms=round(row['latency_p95_ms'], 3),
            reply_pack_p95_ms=timing['reply_created_to_packed_ms'].get('p95'),
            first_seen_floor_drops=peer['quic_below_history_floor_first_seen'],
            packet_queue_drops=peer['quic_datagram_queue_drops'],
            incomplete_measured_requests=row['sent']-peer['measured_delivered'],
            observed_spurious=loss.get('spurious_observed', 0), spurious_cuts=loss.get('spurious_window_reductions', 0),
            recovery_failures=row['recovery_failures'], up_dropped=row['relay']['up_dropped'], down_dropped=row['relay']['down_dropped'],
            lifecycle_pass=all(gates.values()),
        ))
with (root / 'metrics.csv').open('w', newline='') as output:
    writer = csv.DictWriter(output, fieldnames=list(records[0]))
    writer.writeheader()
    writer.writerows(records)
summary = dict(groups=len(runs), cases=len(records), no_loss_cases=sum(r['profile'] != 'delay-jitter-loss' for r in records),
    failed_no_loss_cases=sum(r['profile'] != 'delay-jitter-loss' and r['received'] != r['sent'] for r in records),
    lifecycle_violations=violations, records=records)
(root / 'metrics.json').write_text(json.dumps(summary, indent=2)+'\n')
print(json.dumps({key: value for key, value in summary.items() if key != 'records'}, indent=2))
