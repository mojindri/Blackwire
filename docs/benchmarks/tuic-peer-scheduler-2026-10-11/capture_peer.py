"""Audit socket-write cadence and join ciphertext to raw relay and peer events."""
from collections import Counter
import json
from pathlib import Path
import shutil
import tempfile


def space(value):
    return 'application' if value in ('0-RTT', '1-RTT') else value


def correlate(sends, peer, relay, spacing):
    successful = [event for event in sends if event['success']]
    by_hash = {}
    connections = {}
    for event in successful:
        by_hash.setdefault(event['hash'], []).append(event)
        if event['kind'] == 'normal':
            connections.setdefault(event['conn'], []).append(event['attempt_ns'])
    gaps = [(b-a)/1e6 for times in connections.values() for a,b in zip(times,times[1:])]
    assert gaps and min(gaps) >= spacing - 0.01, (spacing, min(gaps))
    arrivals = [event for event in relay if event['direction'] == 'down'
                and event['stage'] in ('relay_arrival', 'relay_drop')]
    unmatched = [event for event in arrivals if event['hash'] not in by_hash]
    matched = [event for event in arrivals if event['hash'] in by_hash]
    assert all(min(item['attempt_ns'] for item in by_hash[event['hash']]) <= event['time_ns']
               for event in matched), 'relay ciphertext precedes socket attempt'
    packed = {}
    queue_ms = []
    for event in peer:
        if event['stage'] != 'packet_packed':
            continue
        key = (event['handler'], space(event['space']), event['packet'])
        assert key not in packed, 'duplicate packed packet identity'
        packed[key] = event
        writes = by_hash.get(event['hash'], [])
        if len(writes) == 1:
            delay = (writes[0]['attempt_ns'] - event['time_ns']) / 1e6
            assert delay >= 0, 'socket attempt precedes packing'
            queue_ms.append(delay)
    eligible = [event for event in peer if event['stage'] == 'packet_lost'
                and event['ack_eliciting'] and not event['path_probe'] and not event['mtu_probe']]
    matched_losses = []
    before_write = []
    for event in eligible:
        packet = packed.get((event['handler'], space(event['space']), event['packet']))
        writes = by_hash.get(packet['hash'], []) if packet else []
        # Repeated identical ciphertext or packets lacking a socket event cannot
        # establish an exact loss-to-send timestamp and remain unmatched.
        if len(writes) != 1:
            continue
        matched_losses.append(event)
        if event['time_ns'] < writes[0]['attempt_ns']:
            before_write.append(event)
    cuts = [event for event in peer if event['stage'] == 'congestion_event'
            and event['cwnd_after'] < event['cwnd_before']]
    identities = {(e['handler'], space(e['space']), e['packet']) for e in cuts}
    spurious = [e for e in peer if e['stage'] == 'spurious_loss']
    queue_ms.sort()
    counts = Counter(event['hash'] for event in arrivals)
    sent_counts = Counter(event['hash'] for event in successful)
    assert all(count <= sent_counts[hash_] for hash_,count in counts.items() if hash_ in by_hash)
    return dict(connections=len(connections), successful_socket_writes=len(successful),
        failed_socket_writes=sum(not e['success'] for e in sends),
        path_probe_writes=sum(e['kind']=='path_probe' for e in sends),
        min_normal_attempt_gap_ms=min(gaps), relay_down_received=len(arrivals),
        relay_down_matched=len(matched), relay_down_unmatched=len(unmatched),
        eligible_loss_declarations=len(eligible), eligible_losses_matched_to_write=len(matched_losses),
        losses_declared_before_socket_attempt=len(before_write),
        packing_to_write_samples=len(queue_ms),
        packing_to_write_p95_ms=queue_ms[int((len(queue_ms)-1)*.95)] if queue_ms else None,
        packing_to_write_max_ms=max(queue_ms) if queue_ms else None,
        cubic_window_cuts=len(cuts), observed_spurious_losses=len(spurious),
        observed_spurious_window_cuts=sum((e['handler'],space(e['space']),e['packet']) in identities for e in spurious))


def correlate_scheduler(peer, sends, spacing):
    packed = {(e['handler'],space(e['space']),e['packet']):e for e in peer if e['stage']=='packet_packed'}
    writes = {}
    for event in sends:
        if event['success']:
            writes.setdefault(event['hash'],[]).append(event)
    groups = {}
    write_groups = {}
    unmatched = []
    for event in peer:
        if event['stage']!='scheduler_sent':
            continue
        assert event['deadline_mono']-event['admitted_mono']==spacing*1_000_000
        groups.setdefault(event['handler'],[]).append(event['admitted_mono'])
        packet = packed[(event['handler'],space(event['space']),event['packet'])]
        assert packet['ack_eliciting'] and not packet['path_probe'] and not packet['mtu_probe']
        successful = writes.get(packet['hash'],[])
        if len(successful)!=1:
            unmatched.append(dict(handler=event['handler'],packet=event['packet'],space=event['space'],bytes=packet['bytes']))
            continue
        write_groups.setdefault(event['handler'],[]).append(successful[0]['attempt_ns'])
    gaps = [(b-a)/1e6 for group in groups.values() for a,b in zip(group,group[1:])]
    wire_gaps = [(b-a)/1e6 for group in write_groups.values() for a,b in zip(group,group[1:])]
    assert gaps and min(gaps)>=spacing, 'scheduler admission bypassed spacing'
    return dict(scheduler_handlers=len(groups),scheduler_admissions=sum(map(len,groups.values())),
                scheduler_admissions_matched_to_unique_write=sum(map(len,write_groups.values())),
                scheduler_unmatched_packets=unmatched,
                min_scheduler_admission_gap_ms=min(gaps),min_admitted_packet_socket_gap_ms=min(wire_gaps))


def main():
    root = Path(__file__).resolve().parent
    metrics = []
    for run in json.loads((root / 'runs.json').read_text()):
        for row in map(json.loads,(root/run['name']/'results.jsonl').read_text().splitlines()):
            output = root/run['name']/f"peer-{row['profile']}.log"
            if not output.exists():
                marker = 'peer files retained: '
                paths = [line[len(marker):] for line in row['diagnostics'].splitlines() if line.startswith(marker)]
                assert len(paths) == 1
                directory = Path(paths[0]).resolve()
                assert directory.parent == Path(tempfile.gettempdir()).resolve()
                assert directory.name.startswith('blackwire-quic-probe-')
                shutil.copyfile(directory/'peer.log',output)
            sends,peer = [],[]
            for line in output.read_text().splitlines():
                if line.startswith('BW_SEND '):
                    sends.append(json.loads(line[len('BW_SEND '):]))
                elif line.startswith('BW_PEER '):
                    peer.append(json.loads(line[len('BW_PEER '):]))
            relay = list(map(json.loads,(root/run['name']/f"relay-tuic-pooled-{row['profile']}-4096.jsonl").read_text().splitlines()))
            stats = correlate(sends,peer,relay,run['packet_spacing_ms'])
            scheduler = correlate_scheduler(peer,sends,run['scheduler_spacing_ms'])
            assert stats['connections'] == 4, (run['name'],row['profile'],stats)
            assert scheduler['scheduler_handlers']==4
            assert stats['relay_down_unmatched'] == 0, (run['name'],row['profile'],stats)
            assert stats['relay_down_matched'] == stats['successful_socket_writes'], (run['name'],row['profile'],stats)
            metrics.append(dict(run=run['name'],profile=row['profile'],**stats,**scheduler))
    (root/'scheduler-metrics.json').write_text(json.dumps(metrics,indent=2)+'\n')
    print(f'{len(metrics)} scheduler/ciphertext audits passed')


if __name__ == '__main__':
    main()
