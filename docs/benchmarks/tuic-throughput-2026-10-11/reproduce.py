"""Reproduce the sequential sweep using binaries recorded in sources.json."""
import json
import os
from pathlib import Path
import subprocess
import sys

repo = Path(__file__).resolve().parents[3]
if len(sys.argv) != 2:
    raise SystemExit('usage: reproduce.py NEW_OUTPUT_DIRECTORY')
out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True, exist_ok=False)
logs = []
peers = (
    ('stock', '/tmp/blackwire-tuic-peer-loss-20261011/sing-box-trace'),
    ('modified', '/tmp/blackwire-tuic-peer-packet8-20261011/sing-box-trace'),
)


def run_case(flows, spacing, policy, peer, repeat=False):
    name = f'{policy}-packet{spacing}-flows{flows}' + ('-repeat' if repeat else '')
    command = [sys.executable, 'scripts/bench/quic_udp_impairment.py', 'matrix',
        '--isolate', '--diagnostic', '--peer-trace', '--include-loss',
        '--peer-congestion', 'cubic', '--flows', str(flows), '--probe',
        f'/tmp/blackwire-tuic-packet{spacing}-time2-20261011/quic_udp_pool_probe',
        '--output', str(out / name)]
    result = subprocess.run(command, cwd=repo,
        env=dict(os.environ, SING_BOX_BIN=peer, QUIC_GO_LOG_LEVEL='debug'))
    logs.append(dict(name=name, flows=flows, packet_spacing_ms=spacing,
        peer_policy=policy, command=command, peer_binary=peer,
        matrix_exit=result.returncode))
    (out / 'runs.json').write_text(json.dumps(logs, indent=2) + '\n')


for flows in (4, 16, 32):
    for spacing in (2, 1):
        for policy, peer in peers:
            run_case(flows, spacing, policy, peer)
for policy, peer in peers:
    run_case(32, 2, policy, peer, repeat=True)
raise SystemExit(any(run['matrix_exit'] for run in logs))
