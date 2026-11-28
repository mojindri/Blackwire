"""Preserve multi-connection raw peer evidence and audit each queue separately."""
import json
from pathlib import Path
import shutil
import tempfile

root = Path(__file__).resolve().parent
metrics = []
for run in json.loads((root / 'runs.json').read_text()):
    if not run.get('retain_peer'):
        continue
    for row in map(json.loads, (root / run['name'] / 'results.jsonl').read_text().splitlines()):
        output = root / run['name'] / f"peer-{row['profile']}.log"
        if not output.exists():
            marker = 'peer files retained: '
            paths = [line[len(marker):] for line in row['diagnostics'].splitlines() if line.startswith(marker)]
            assert len(paths) == 1
            directory = Path(paths[0]).resolve()
            assert directory.parent == Path(tempfile.gettempdir()).resolve()
            assert directory.name.startswith('blackwire-quic-probe-')
            shutil.copyfile(directory / 'peer.log', output)
        queues = {}
        peer = []
        for line in output.read_text().splitlines():
            if line.startswith('BW_PACER '):
                event = json.loads(line[len('BW_PACER '):])
                queues.setdefault(event['queue'], []).append(event['time_ns'])
            elif line.startswith('BW_PEER '):
                peer.append(json.loads(line[len('BW_PEER '):]))
        assert len(queues) == 4, (run['name'], row['profile'], len(queues))
        gaps = [(b-a)/1e6 for times in queues.values() for a,b in zip(times, times[1:])]
        # Timestamp is logged just after the deadline update. Allow 0.2ms logging
        # jitter; this measures frame dequeue, never kernel ciphertext sends.
        assert gaps and min(gaps) >= 4.8, (run['name'], row['profile'], min(gaps))
        reductions = [e for e in peer if e['stage'] == 'congestion_event' and e['cwnd_after'] < e['cwnd_before']]
        spurious = [e for e in peer if e['stage'] == 'spurious_loss']
        lowered = {(e['handler'], e['space'], e['packet']) for e in reductions}
        spurious_cuts = sum((e['handler'], e['space'], e['packet']) in lowered for e in spurious)
        metrics.append(dict(run=run['name'], profile=row['profile'], queues=len(queues),
            dequeues=sum(map(len, queues.values())), min_dequeue_gap_ms=min(gaps),
            cubic_window_cuts=len(reductions), observed_spurious_losses=len(spurious),
            observed_spurious_window_cuts=spurious_cuts))
(root / 'peer-metrics.json').write_text(json.dumps(metrics, indent=2) + '\n')
print(f'{len(metrics)} per-queue cadence audits passed')
