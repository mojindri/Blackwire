"""Replay recorded admission cases sequentially into a new directory."""
import json
import os
from pathlib import Path
import subprocess
import sys

source = Path(__file__).resolve().parent
repo = source.parents[2]
if len(sys.argv) != 2:
    raise SystemExit('usage: reproduce.py NEW_OUTPUT_DIRECTORY')
output = Path(sys.argv[1]).resolve()
output.mkdir(parents=True, exist_ok=False)
runs = []
for recorded in json.loads((source/'runs.json').read_text()):
    command = list(recorded['command'])
    command[0] = sys.executable
    command[command.index('--output')+1] = str(output/recorded['name'])
    result = subprocess.run(command, cwd=repo, env=dict(os.environ,
        SING_BOX_BIN='/tmp/blackwire-tuic-peer-loss-20261011/sing-box-trace',
        QUIC_GO_LOG_LEVEL='debug'))
    runs.append(dict(recorded, command=command, matrix_exit=result.returncode))
    (output/'runs.json').write_text(json.dumps(runs, indent=2)+'\n')
raise SystemExit(any(run['matrix_exit'] for run in runs))
