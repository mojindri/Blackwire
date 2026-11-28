"""Audit exact ciphertext joins and retain full-size recovery loss per round."""
import csv
import json
from pathlib import Path

root=Path(__file__).resolve().parent
records,violations=[],[]
for run in json.loads((root/'runs.json').read_text()):
    for line in (root/run['name']/'results.jsonl').read_text().splitlines():
        row=json.loads(line)
        relay=[json.loads(line) for line in (root/run['name']/f"relay-tuic-pooled-{row['profile']}-4096.jsonl").read_text().splitlines()]
        counts={}
        for event in relay:
            if event['stage']=='relay_drop':
                key=event['phase']+'_'+event['direction']
                counts[key]=counts.get(key,0)+1
        confirmed=row['confirmed_peer_drops']
        continuous=run['sustained'] and row['profile']=='delay-jitter-loss'
        client=[json.loads(line) for line in (root/run['name']/f"peer-tuic-pooled-{row['profile']}-4096.client.jsonl").read_text().splitlines()]
        recovery_tags=[event['tag'] for event in client if event['stage']=='exchange_start' and event['bytes']==4096 and event['tag'].startswith('ffffffff')]
        gates=dict(
            flow_counts=row['flows']==32 and row['max_in_flight']==4 and row['sent']==256,
            measured_scope=row['peer_trace']['reply_timing']['requests']==256,
            recovery_counts=row['recovery_payload_bytes']==4096 and row['recovery_sent']==128 and len(row['recovery_round_received'])==4 and sum(row['recovery_round_received'])+row['recovery_failures']==128,
            recovery_trace=len(recovery_tags)==len(set(recovery_tags))==128+(32 if continuous else 0),
            sustained_mode=row['sustained_loss']==continuous,
            post_loss_count=row['post_loss_recovery_sent']==(32 if continuous else 0),
            real_recovery_drops=not continuous or counts.get('recovery_up',0)+counts.get('recovery_down',0)>0,
            disabled_drops=not counts.get('post_loss_up',0) and not counts.get('post_loss_down',0) and (continuous or not counts.get('recovery_down',0) and not counts.get('recovery_up',0)),
            drop_counts=sum(value for key,value in counts.items() if key.endswith('_down'))==row['relay']['down_dropped']==confirmed['downstream_drops'],
            ciphertext=row['socket_packets']['relay_unmatched']==row['relay']['up_dropped'],
            space_join=confirmed['observed_spurious']==0 and confirmed['declared_before_drop']==0,
            integrity=row['frame_transmission_gap']==0 and row['send_errors']==0 and row['warmup_failures']==0 and row['remote_tuic_socket_released'] and row['udp_flow_sockets_released'] and not row['relay_errors'] and all(row['relay'][key]==0 for key in ('admission_dropped','queue_dropped','socket_errors','trace_dropped')),
        )
        violations.extend([run['name'],row['profile'],key] for key,value in gates.items() if not value)
        records.append(dict(run=run['name'],policy=run['policy'],profile=row['profile'],received=row['received'],sent=row['sent'],
            recovery_round_received=row['recovery_round_received'],recovery_failures=row['recovery_failures'],
            post_loss_recovery_failures=row['post_loss_recovery_failures'],post_loss_recovery_sent=row['post_loss_recovery_sent'],survivor_ok=row['survivor_ok'],exit=row['exit_code'],
            drops=counts,confirmed_downstream_drops=confirmed['downstream_drops'],matched=confirmed['matched_packets'],unmatched=confirmed['unmatched_packets'],
            eligible=confirmed['eligible_packets'],declared=confirmed['eligible_declared'],unobserved=confirmed['eligible_without_observed_declaration'],
            detect_p50_ms=confirmed['drop_to_declaration_ms'].get('p50'),detect_p95_ms=confirmed['drop_to_declaration_ms'].get('p95'),
            time_only=confirmed['time_only'],packet_only=confirmed['packet_only'],both=confirmed['both']))
with (root/'metrics.csv').open('w',newline='') as output:
    writer=csv.DictWriter(output,fieldnames=list(records[0]));writer.writeheader();writer.writerows(records)
(root/'metrics.json').write_text(json.dumps(dict(cases=len(records),integrity_violations=violations,records=records),indent=2)+'\n')
print(json.dumps(dict(cases=len(records),integrity_violations=violations)))
