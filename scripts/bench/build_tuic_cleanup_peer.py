#!/usr/bin/env python3
"""Isolate pinned peer callback cleanup fix; never changes module cache or pacing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    manifest = {'purpose': 'private peer cleanup identity fix; not an unmodified peer', 'modules': {}}
    for name, version in [('sing-box', 'v1.13.13'), ('sing-quic', 'v0.6.1')]:
        module = json.loads(subprocess.check_output(['go', 'mod', 'download', '-json', f'github.com/sagernet/{name}@{version}'], text=True))
        manifest['modules'][name] = module
        shutil.copytree(module['Dir'], root / name)
        for directory, _, files in os.walk(root / name):
            Path(directory).chmod(0o755)
            for file in files:
                (Path(directory) / file).chmod(0o644)
    quic = root / 'sing-quic'
    subprocess.run(['go', 'mod', 'edit', '-require=github.com/sagernet/quic-go@v0.59.0-sing-box-mod.4',
                    '-require=github.com/sagernet/sing@v0.8.10'], cwd=quic, check=True)
    test = Path(__file__).with_name('tuic_peer_cleanup_test.go')
    shutil.copy(test, quic / 'tuic/blackwire_cleanup_test.go')
    subprocess.run(['gofmt', '-w', str(quic / 'tuic/blackwire_cleanup_test.go')], check=True)
    check = ['go', 'test', '-mod=mod', '-race', './tuic', '-run', 'TestCleanupUsesOriginalSessionAfterMessagePoolReuse', '-count=1']
    baseline = subprocess.run(check, cwd=quic, text=True, capture_output=True)
    (root / 'baseline-test.log').write_text(baseline.stdout + baseline.stderr)
    if baseline.returncode == 0 or 'pooled message changed cleanup identity' not in baseline.stdout:
        raise RuntimeError('expected pinned baseline regression did not reproduce')
    source = quic / 'tuic/service_packet.go'
    before = source.read_text()
    old = '''\tif !loaded || common.Done(udpConn.ctx) {
\t\tudpConn = newUDPPacketConn'''
    new = '''\tif !loaded || common.Done(udpConn.ctx) {
\t\tsessionID := message.sessionID
\t\tudpConn = newUDPPacketConn'''
    assert before.count(old) == 1
    after = before.replace(old, new).replace('delete(s.udpConnMap, message.sessionID)', 'delete(s.udpConnMap, sessionID)')
    source.write_text(after)
    subprocess.run(['gofmt', '-w', str(source)], check=True)
    fixed = subprocess.run(check, cwd=quic, text=True, capture_output=True)
    (root / 'fixed-test.log').write_text(fixed.stdout + fixed.stderr)
    fixed.check_returncode()
    box = root / 'sing-box'
    subprocess.run(['go', 'mod', 'edit', f'-replace=github.com/sagernet/sing-quic={quic}'], cwd=box, check=True)
    binary = root / 'sing-box-cleanup'
    subprocess.run(['go', 'build', '-mod=mod', '-tags', 'with_quic', '-ldflags',
                    '-X github.com/sagernet/sing-box/constant.Version=1.13.13-blackwire-cleanup',
                    '-o', str(binary), './cmd/sing-box'], cwd=box, check=True)
    manifest.update(baseline_exit=baseline.returncode, fixed_exit=fixed.returncode,
        patch_before_sha256=hashlib.sha256(before.encode()).hexdigest(),
        patch_after_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
        binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        test_sha256=hashlib.sha256(test.read_bytes()).hexdigest())
    (root / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(binary)


if __name__ == '__main__':
    main()
