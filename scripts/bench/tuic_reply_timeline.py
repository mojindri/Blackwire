"""Correlate bounded loopback probe tags with peer reply queue/packing stages."""
import math


def summarize_peer_reply_congestion(rows, events):
    if len({e['handler'] for e in events}) > 1:
        raise ValueError('reply congestion correlation requires one peer handler')
    reductions = [e for e in events if e['stage'] == 'congestion_event' and e['cwnd_after'] < e['cwnd_before']]
    gates = [e for e in events if e['stage'] == 'congestion_blocked']
    matched = 0
    for row in rows:
        if 'reply_created_ns' not in row or 'last_fragment_packed_ns' not in row:
            continue
        start, end = row['reply_created_ns'], row['last_fragment_packed_ns']
        matched += 1
        row['peer_window_reductions_during_reply_wait'] = sum(start <= e['time_ns'] <= end for e in reductions)
        blocks = [e for e in gates if start <= e['time_ns'] <= end]
        row['peer_congestion_blocks_during_reply_wait'] = len(blocks)
        if blocks:
            row['peer_min_cwnd_during_reply_wait'] = min(e['cwnd'] for e in blocks)
    return dict(matched_requests=matched,
        requests_with_window_reduction=sum(row.get('peer_window_reductions_during_reply_wait', 0) > 0 for row in rows),
        requests_with_congestion_block=sum(row.get('peer_congestion_blocks_during_reply_wait', 0) > 0 for row in rows))


def summarize_peer_loss(events):
    def distribution(values):
        values = sorted(values)
        return {'count': len(values), 'p50': values[math.ceil(len(values)*.5)-1],
                'p95': values[math.ceil(len(values)*.95)-1], 'max': values[-1]} if values else {'count': 0}
    def space(e):
        return '1-RTT' if e.get('space') in ('0-RTT', '1-RTT') else e.get('space')
    losses = {}
    for e in events:
        if e['stage'] == 'packet_lost':
            losses[(e['handler'], space(e), e['packet'])] = e
    result = {}
    for name in sorted({space(e) for e in events if e.get('space')}):
        rows = [e for e in events if space(e) == name]
        lost = [e for e in rows if e['stage'] == 'packet_lost']
        cc = [e for e in rows if e['stage'] == 'congestion_event']
        samples = [e for e in rows if e['stage'] == 'rtt_sample']
        spurious = [e for e in rows if e['stage'] == 'spurious_loss']
        spurious_keys = {(e['handler'], e['packet']) for e in spurious}
        traced = [losses[(e['handler'], name, e['packet'])] for e in spurious
                  if (e['handler'], name, e['packet']) in losses]
        result[name] = dict(lost_packets=len(lost),
            time_only=sum(e['time_lost'] and not e['packet_lost'] for e in lost),
            packet_only=sum(e['packet_lost'] and not e['time_lost'] for e in lost),
            both=sum(e['time_lost'] and e['packet_lost'] for e in lost),
            loss_from_ack=sum(e['due_to_ack'] for e in lost),
            loss_from_timer=sum(not e['due_to_ack'] for e in lost),
            congestion_events=len(cc), window_reductions=sum(e['cwnd_after'] < e['cwnd_before'] for e in cc),
            spurious_observed=len(spurious), spurious_with_traced_loss=len(traced),
            spurious_cc_eligible=sum(e['ack_eliciting'] and not e['path_probe'] and not e['mtu_probe'] for e in traced),
            spurious_window_reductions=sum(e['cwnd_after'] < e['cwnd_before'] and
                (e['handler'], e['packet']) in spurious_keys for e in cc),
            spurious_time_only=sum(e['time_lost'] and not e['packet_lost'] for e in traced),
            spurious_packet_only=sum(e['packet_lost'] and not e['time_lost'] for e in traced),
            spurious_both=sum(e['time_lost'] and e['packet_lost'] for e in traced),
            loss_age_ms=distribution([e['age_us']/1000 for e in lost]),
            loss_delay_ms=distribution([e['loss_delay_us']/1000 for e in lost]),
            rtt_sample_ms=distribution([e['sample_us']/1000 for e in samples]),
            applied_ack_delay_ms=distribution([e['ack_delay_us']/1000 for e in samples]),
            cwnd_after=distribution([e['cwnd_after'] for e in cc]))
    blocked = [e for e in events if e['stage'] == 'congestion_blocked']
    result['congestion_blocks'] = dict(count=len(blocked), cwnd=distribution([e['cwnd'] for e in blocked]),
                                     in_flight=distribution([e['in_flight'] for e in blocked]))
    return result


def summarize_client_loss(events):
    """Count both loss predicates independently; a suspected loss is not a drop."""
    def distribution(values):
        values = sorted(values)
        return {'count': len(values), 'p50': values[math.ceil(len(values)*0.5)-1],
                'p95': values[math.ceil(len(values)*0.95)-1], 'max': values[-1]} if values else {'count': 0}
    result = {}
    for space in sorted({e['space'] for e in events if e['stage'] in (
            'client_packet_lost', 'client_ack', 'client_rtt_sample', 'client_congestion_event')}):
        rows = [e for e in events if e.get('space') == space]
        lost = [e for e in rows if e['stage'] == 'client_packet_lost']
        causes = {'time_only': 0, 'packet_only': 0, 'both': 0}
        for e in lost:
            if not e['time_lost'] and not e['packet_lost']:
                raise ValueError('loss event has neither predicate')
            causes['both' if e['time_lost'] and e['packet_lost'] else
                   'time_only' if e['time_lost'] else 'packet_only'] += 1
        acks = [e for e in rows if e['stage'] == 'client_ack']
        samples = [e for e in rows if e['stage'] == 'client_rtt_sample']
        congestion = [e for e in rows if e['stage'] == 'client_congestion_event']
        result[space] = dict(causes, lost_packets=len(lost),
            loss_from_ack=sum(e['due_to_ack'] for e in lost),
            loss_from_timer=sum(not e['due_to_ack'] for e in lost),
            ack_only_losses=sum(not e['ack_eliciting'] for e in lost),
            loss_age_ms=distribution([e['age_us']/1000 for e in lost]),
            loss_delay_ms=distribution([e['loss_delay_us']/1000 for e in lost]),
            packet_gap=distribution([e['gap'] for e in lost]),
            ack_count=len(acks),
            ack_interval_ms=distribution([(b['time_ns']-a['time_ns'])/1e6 for a, b in zip(acks, acks[1:])]),
            rtt_sample_ms=distribution([e['sample_us']/1000 for e in samples]),
            ack_delay_ms=distribution([e['ack_delay_us']/1000 for e in samples]),
            congestion_events=len(congestion),
            window_reductions=sum(e['cwnd_after'] < e['cwnd_before'] for e in congestion),
            window_unchanged=sum(e['cwnd_after'] == e['cwnd_before'] for e in congestion),
            window_increases=sum(e['cwnd_after'] > e['cwnd_before'] for e in congestion),
            persistent_events=sum(e['persistent'] for e in congestion))
    return result


def summarize(peer, quic, client):
    requests = {}
    for event in client:
        if event['bytes'] != 4096 or event.get('tag', '').startswith('ffffffff'):
            continue
        item = requests.setdefault(event['tag'], {'tag': event['tag']})
        stage = event['stage']
        if stage in ('exchange_start', 'send_accepted', 'send_timeout', 'exchange_timeout_or_error'):
            item[stage + '_ns'] = event['time_ns']
        elif stage in ('reply_received', 'stale_reply_received', 'late_reply_received'):
            item.setdefault('client_read_ns', event['time_ns'])
            item['client_read_stage'] = stage
    packet_tags = {}
    for event in peer:
        if event['stage'] == 'delivered' and event['bytes'] == 4096 and event.get('tag') in requests:
            requests[event['tag']]['peer_request_delivered_ns'] = event['time_ns']
        if event['stage'] == 'reply_created' and event['bytes'] == 4096:
            packet_tags[(event['assoc'], event['packet'])] = event['tag']
            if event['tag'] in requests:
                requests[event['tag']]['reply_created_ns'] = event['time_ns']
    for event in peer:
        tag = packet_tags.get((event['assoc'], event['packet']))
        if tag not in requests:
            continue
        item = requests[tag]
        if event['stage'] == 'reply_fragment_accepted':
            item['last_fragment_accepted_ns'] = max(item.get('last_fragment_accepted_ns', 0), event['time_ns'])
    queued = {}
    waits = []
    for event in quic:
        if event['stage'] not in ('reply_queued', 'reply_packed'):
            continue
        if event['stage'] == 'reply_queued':
            queued[event['hash']] = event['time_ns']
            continue
        if event['hash'] in queued:
            waits.append((event['time_ns'] - queued.pop(event['hash'])) / 1e6)
        header = bytes.fromhex(event['header'])
        if len(header) != 8 or header[:2] != b'\x05\x02':
            continue
        tag = packet_tags.get((int.from_bytes(header[2:4], 'big'), int.from_bytes(header[4:6], 'big')))
        if tag in requests:
            item = requests[tag]
            item['last_fragment_packed_ns'] = max(item.get('last_fragment_packed_ns', 0), event['time_ns'])
    pairs = {
        'start_to_send_accepted_ms': ('exchange_start_ns', 'send_accepted_ns'),
        'start_to_peer_delivery_ms': ('exchange_start_ns', 'peer_request_delivered_ns'),
        'peer_delivery_to_reply_created_ms': ('peer_request_delivered_ns', 'reply_created_ns'),
        'start_to_reply_created_ms': ('exchange_start_ns', 'reply_created_ns'),
        'reply_created_to_accepted_ms': ('reply_created_ns', 'last_fragment_accepted_ns'),
        'reply_created_to_packed_ms': ('reply_created_ns', 'last_fragment_packed_ns'),
        'packed_to_client_read_ms': ('last_fragment_packed_ns', 'client_read_ns'),
        'start_to_client_read_ms': ('exchange_start_ns', 'client_read_ns'),
    }
    rows = list(requests.values())
    for item in rows:
        for name, (start, end) in pairs.items():
            if start in item and end in item:
                item[name] = (item[end] - item[start]) / 1e6
    def distribution(values):
        values = sorted(values)
        return {'count': len(values), 'p50': values[max(0, math.ceil(len(values)*0.5)-1)],
                'p95': values[max(0, math.ceil(len(values)*0.95)-1)], 'max': values[-1]} if values else {'count': 0}
    stats = {name: distribution([item[name] for item in rows if name in item]) for name in pairs}
    stats['frame_queue_to_packed_ms'] = distribution(waits)
    stats['frames_queued_without_packing'] = len(queued)
    stats['requests'] = len(rows)
    stats['send_timeouts_observed'] = sum('send_timeout_ns' in item for item in rows)
    stats['client_reads_observed'] = sum('client_read_ns' in item for item in rows)
    stats['reply_created_observed'] = sum('reply_created_ns' in item for item in rows)
    stats['timeout_reply_packed_after_deadline'] = sum(
        item.get('last_fragment_packed_ns', 0) > item['exchange_timeout_or_error_ns']
        for item in rows if 'exchange_timeout_or_error_ns' in item)
    return stats, rows


def summarize_request_path(peer, quic, client, relay):
    """Single-connection trace: pair short-header packets with their decoded frames."""
    _, rows = summarize(peer, quic, client)
    requests = {row['tag']: row for row in rows}
    tags = {(e['assoc'], e['packet']): e['tag'] for e in peer
            if e['stage'] == 'delivered' and e['bytes'] == 4096 and e.get('tag') in requests}
    arrivals, forwards = {}, {}
    for event in relay:
        if event.get('direction') != 'up' or event['stage'] not in ('relay_arrival', 'relay_forward'):
            continue
        table = arrivals if event['stage'] == 'relay_arrival' else forwards
        if event['hash'] in table:
            raise ValueError('ambiguous duplicate encrypted packet hash')
        table[event['hash']] = event['time_ns']
    last = {}
    active = None
    for event in quic:
        if event['stage'] == 'packet_start':
            if active is not None:
                raise ValueError('overlapping packet contexts: requires one connection')
            active = event['hash']
        elif event['stage'] == 'packet_end':
            if active != event['hash']:
                raise ValueError('unmatched packet context')
            active = None
        elif event['stage'] == 'request_frame':
            header = bytes.fromhex(event['header'])
            if active is None or len(header) != 8 or header[:2] != b'\x05\x02':
                continue
            key = (int.from_bytes(header[2:4], 'big'), int.from_bytes(header[4:6], 'big'))
            tag = tags.get(key)
            if tag:
                last[tag] = (active, event['time_ns'], event['header'])
    pairs = {
        'start_to_limiting_relay_arrival_ms': ('exchange_start_ns', 'limiting_relay_arrival_ns'),
        'accepted_to_limiting_relay_arrival_ms': ('send_accepted_ns', 'limiting_relay_arrival_ns'),
        'limiting_relay_residence_ms': ('limiting_relay_arrival_ns', 'limiting_relay_forward_ns'),
        'relay_forward_to_peer_frame_ms': ('limiting_relay_forward_ns', 'limiting_peer_frame_ns'),
        'peer_frame_to_delivery_ms': ('limiting_peer_frame_ns', 'peer_request_delivered_ns'),
    }
    for tag, (packet_hash, frame_time, header) in last.items():
        if packet_hash not in arrivals or packet_hash not in forwards:
            continue
        row = requests[tag]
        row.update(limiting_packet_hash=packet_hash, limiting_header=header, limiting_peer_frame_ns=frame_time,
                   limiting_relay_arrival_ns=arrivals[packet_hash], limiting_relay_forward_ns=forwards[packet_hash])
        for name, (start, end) in pairs.items():
            if start in row and end in row:
                row[name] = (row[end] - row[start]) / 1e6
    def distribution(values):
        values = sorted(values)
        return {'count': len(values), 'p50': values[max(0, math.ceil(len(values)*0.5)-1)],
                'p95': values[max(0, math.ceil(len(values)*0.95)-1)], 'max': values[-1]} if values else {'count': 0}
    stats = {name: distribution([row[name] for row in rows if name in row]) for name in pairs}
    stats['matched_requests'] = sum('limiting_packet_hash' in row for row in rows)
    stats['requests'] = len(rows)
    stats['unmatched_completed_requests'] = sum('peer_request_delivered_ns' in row and 'limiting_packet_hash' not in row for row in rows)
    return stats, rows


def summarize_client_queue(rows, events):
    queued, packed = {}, {}
    gates = {'client_congestion_blocked': [], 'client_pacing_blocked': []}
    for event in events:
        if event['stage'] in ('client_queued', 'client_packed') and (
                len(event['header']) != 16 or not event['header'].startswith('0502')):
            continue
        if event['stage'] == 'client_queued':
            if event['header'] in queued:
                raise ValueError('client header reused: bounded single-connection trace required')
            queued[event['header']] = event['time_ns']
        elif event['stage'] == 'client_packed':
            packed[event['header']] = event['time_ns']
        elif event['stage'] in gates:
            gates[event['stage']].append(event)
    pairs = {
        'limiting_client_queue_to_packed_ms': ('limiting_client_queued_ns', 'limiting_client_packed_ns'),
        'limiting_client_packed_to_relay_arrival_ms': ('limiting_client_packed_ns', 'limiting_relay_arrival_ns'),
    }
    for row in rows:
        header = row.get('limiting_header')
        if header not in queued or header not in packed:
            continue
        row['limiting_client_queued_ns'] = queued[header]
        row['limiting_client_packed_ns'] = packed[header]
        for name, (start, end) in pairs.items():
            row[name] = (row[end] - row[start]) / 1e6
    def distribution(values):
        values = sorted(values)
        return {'count': len(values), 'p50': values[max(0, math.ceil(len(values)*0.5)-1)],
                'p95': values[max(0, math.ceil(len(values)*0.95)-1)], 'max': values[-1]} if values else {'count': 0}
    stats = {name: distribution([row[name] for row in rows if name in row]) for name in pairs}
    stats['matched_requests'] = sum('limiting_client_packed_ns' in row for row in rows)
    for name, gate_events in gates.items():
        stats[name] = {'count': len(gate_events),
                       'cwnd': distribution([e['cwnd'] for e in gate_events]),
                       'queued_bytes': distribution([e['queued_bytes'] for e in gate_events]),
                       'in_flight': distribution([e['in_flight'] for e in gate_events])}
    return stats, rows


def summarize_fragment_cadence(events):
    """Distinguish sender enqueue spacing from Quinn frame-packing bursts."""
    result = {}
    for stage in ('client_queued', 'client_packed'):
        times = [e['time_ns'] for e in events if e['stage'] == stage
                 and e.get('header', '').startswith('0502')]
        intervals = [(b-a)/1e6 for a, b in zip(times, times[1:])]
        if any(value < 0 for value in intervals):
            raise ValueError('fragment trace clock moved backwards')
        values = sorted(intervals)
        result[stage] = dict(frames=len(times), intervals=len(values),
            below_one_ms=sum(value < 1 for value in values))
        if values:
            result[stage].update(min_ms=values[0], p50_ms=values[math.ceil(len(values)*.5)-1],
                                p95_ms=values[math.ceil(len(values)*.95)-1])
    return result


def summarize_socket_packets(events, relay):
    arrivals = {e['hash'] for e in relay if e['stage'] == 'relay_arrival' and e['direction'] == 'up'}
    times = [e['time_ns'] for e in events if e['stage'] == 'packet_sent']
    intervals = sorted((b-a)/1e6 for a, b in zip(times, times[1:]))
    if intervals and intervals[0] < 0:
        raise ValueError('socket trace clock moved backwards')
    sends = [e for e in events if e['stage'] == 'packet_sent']
    stats = dict(packets=len(sends), bytes=sum(e['bytes'] for e in sends),
                 relay_matched=sum(e['hash'] in arrivals for e in sends),
                 relay_unmatched=sum(e['hash'] not in arrivals for e in sends))
    if intervals:
        stats.update(min_interval_ms=intervals[0], p50_interval_ms=intervals[math.ceil(len(intervals)*.5)-1],
                     p95_interval_ms=intervals[math.ceil(len(intervals)*.95)-1])
    return stats


def summarize_confirmed_peer_drops(peer, relay):
    """Join exact dropped downstream ciphertext to application PN and loss event."""
    def space(event):
        return '1-RTT' if event.get('space') in ('0-RTT', '1-RTT') else event.get('space')
    packed, lost, spurious = {}, {}, set()
    for event in peer:
        key = (event.get('handler'), space(event), event.get('packet'))
        if event['stage'] == 'packet_packed':
            if event['hash'] in packed:
                raise ValueError('ambiguous duplicate peer ciphertext hash')
            packed[event['hash']] = event
        elif event['stage'] == 'packet_lost':
            if key in lost:
                raise ValueError('duplicate loss declaration for peer packet')
            lost[key] = event
        elif event['stage'] == 'spurious_loss':
            spurious.add(key)
    forwarded = {event['hash'] for event in relay
                 if event.get('direction') == 'down' and event['stage'] == 'relay_forward'}
    rows, seen = [], set()
    for drop in relay:
        if drop.get('direction') != 'down' or drop['stage'] != 'relay_drop':
            continue
        if drop['hash'] in seen or drop['hash'] in forwarded:
            raise ValueError('ambiguous dropped and/or forwarded peer ciphertext')
        seen.add(drop['hash'])
        row = dict(hash=drop['hash'], phase=drop.get('phase', 'unknown'), drop_ns=drop['time_ns'], matched=False)
        packet = packed.get(drop['hash'])
        if packet is not None:
            key = (packet['handler'], space(packet), packet['packet'])
            row.update(matched=True, handler=key[0], space=key[1], packet=key[2],
                ack_eliciting=packet['ack_eliciting'], path_probe=packet['path_probe'], mtu_probe=packet['mtu_probe'],
                eligible=packet['ack_eliciting'] and not packet['path_probe'] and not packet['mtu_probe'],
                packed_to_drop_ms=(drop['time_ns']-packet['time_ns'])/1e6,
                observed_spurious=key in spurious, declared=key in lost)
            if key in lost:
                event = lost[key]
                row.update(drop_to_declaration_ms=(event['time_ns']-drop['time_ns'])/1e6,
                    time_lost=event['time_lost'], packet_lost=event['packet_lost'],
                    due_to_ack=event['due_to_ack'], gap=event['gap'])
        rows.append(row)
    matched = [row for row in rows if row['matched']]
    eligible = [row for row in matched if row['eligible']]
    declared = [row for row in eligible if row['declared']]
    def distribution(values):
        values = sorted(values)
        return dict(count=len(values), p50=values[math.ceil(len(values)*.5)-1],
                    p95=values[math.ceil(len(values)*.95)-1], max=values[-1]) if values else dict(count=0)
    return dict(downstream_drops=len(rows), matched_packets=len(matched), unmatched_packets=len(rows)-len(matched),
        eligible_packets=len(eligible), eligible_declared=len(declared),
        eligible_without_observed_declaration=len(eligible)-len(declared),
        observed_spurious=sum(row['observed_spurious'] for row in matched),
        declared_before_drop=sum(row['drop_to_declaration_ms']<0 for row in declared),
        drop_to_declaration_ms=distribution([row['drop_to_declaration_ms'] for row in declared if row['drop_to_declaration_ms']>=0]),
        time_only=sum(row['time_lost'] and not row['packet_lost'] for row in declared),
        packet_only=sum(row['packet_lost'] and not row['time_lost'] for row in declared),
        both=sum(row['time_lost'] and row['packet_lost'] for row in declared)), rows
