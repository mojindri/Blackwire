"""Retain admission cancellations, queue delay and recovery failures per case."""
import csv
import json
import math
from pathlib import Path

root = Path(__file__).resolve().parent
records, violations = [], []

def dist(values):
    values = sorted(values)
    return dict(count=len(values), p95=values[math.ceil(len(values)*.95)-1], max=values[-1]) if values else dict(count=0)

for run in json.loads((root/'runs.json').read_text()):
    for line in (root/run['name']/'results.jsonl').read_text().splitlines():
        row = json.loads(line)
        events = [json.loads(line) for line in (root/run['name']/f"peer-tuic-pooled-{row['profile']}-4096.client.jsonl").read_text().splitlines()]
        tagged = {}
        for event in events:
            if event['bytes'] == 4096:
                tagged.setdefault(event['tag'], {})[event['stage']] = event['time_ns']
        waits, elapsed, admission_timeouts = [], [], 0
        peak, active = 0, 0
        admitted = set()
        for event in sorted(events, key=lambda event: event['time_ns']):
            if event['bytes'] != 4096:
                continue
            if event['stage'] == 'admission_acquired':
                admitted.add(event['tag'])
                active += 1
                peak = max(peak, active)
            elif event['tag'] in admitted and event['stage'] in ('reply_received', 'exchange_timeout_or_error'):
                admitted.remove(event['tag'])
                active -= 1
        for stages in tagged.values():
            if 'admission_acquired' in stages:
                waits.append((stages['admission_acquired']-stages['admission_start'])/1e6)
            if 'reply_received' in stages:
                elapsed.append((stages['reply_received']-stages['admission_start'])/1e6)
            admission_timeouts += 'admission_timeout' in stages
        gates = dict(
            requested_count=row['flows']==32 and row['sent']==256 and row['max_in_flight']==run['max_in_flight'],
            requested_deadline=row['deadline_includes_admission']==run['deadline_includes_admission'],
            traces=len(tagged)==256 and peak<=run['max_in_flight'] and not admitted,
            warmup=row['warmup_failures']==0,
            send_errors=row['send_errors']==0,
            release=row['remote_tuic_socket_released'] and row['udp_flow_sockets_released'],
            transmission_gap=row['frame_transmission_gap']==0,
            relay_resources=not row['relay_errors'] and all(row['relay'][key]==0 for key in ('admission_dropped','queue_dropped','socket_errors','trace_dropped')),
            ciphertext=row['socket_packets']['relay_unmatched']==row['relay']['up_dropped'],
            socket_spacing=row['socket_packets']['min_interval_ms']>=2,
        )
        violations.extend([run['name'],row['profile'],key] for key,passed in gates.items() if not passed)
        records.append(dict(run=run['name'], profile=row['profile'], max_in_flight=run['max_in_flight'],
            admission_deadline=row['deadline_includes_admission'], received=row['received'], sent=row['sent'],
            queue_inclusive_timely=sum(value<=1000 for value in elapsed), admission_timeouts=admission_timeouts,
            admission_wait_p95_ms=dist(waits).get('p95'), observed_queue_to_reply_p95_ms=dist(elapsed).get('p95'),
            timely_kib_s=row['received']*4*1000/row['traffic_ms'],
            queue_inclusive_kib_s=sum(value<=1000 for value in elapsed)*4*1000/row['traffic_ms'],
            peak_admitted=peak, recovery_failures=row['recovery_failures'], survivor_ok=row['survivor_ok'], exit=row['exit_code'],
            peer_delivered=row['peer_trace']['measured_delivered'],
            reply_pack_p95_ms=row['peer_trace']['reply_timing']['reply_created_to_packed_ms'].get('p95'),
            first_seen_floor_drops=row['peer_trace']['quic_below_history_floor_first_seen'],
            peer_queue_drops=row['peer_trace']['quic_datagram_queue_drops']))
with (root/'metrics.csv').open('w',newline='') as output:
    writer=csv.DictWriter(output,fieldnames=list(records[0])); writer.writeheader(); writer.writerows(records)
(root/'metrics.json').write_text(json.dumps(dict(cases=len(records),integrity_violations=violations,records=records),indent=2)+'\n')
print(json.dumps(dict(cases=len(records),integrity_violations=violations)))
