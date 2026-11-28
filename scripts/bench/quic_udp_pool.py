#!/usr/bin/env python3
"""Fresh-process local sing-box comparison; requires the release probe, lsof and ps."""
import argparse
import json
import os
import platform
import signal
import statistics
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--probe", type=Path, default=Path("target/release/examples/quic_udp_pool_probe"))
    parser.add_argument("--summarize-only", action="store_true")
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error("repetitions must be positive")
    if args.summarize_only:
        rows = [json.loads(line) for line in (args.output / "results.jsonl").read_text().splitlines()]
        write_report(args.output, rows)
        return
    args.output.mkdir(parents=True, exist_ok=True)
    rows = []
    cases = [(protocol, flows, 10, 64, "comparison")
             for protocol in ("tuic", "hysteria2") for flows in (4, 32, 128)]
    cases += [(protocol, 4, 3, size, "boundary")
              for protocol in ("tuic", "hysteria2") for size in (0, 4096)]
    cases += [("tuic", 4, 3, 8192, "boundary")]
    # These deliberately exceed this peer/platform's supported sizes. Retain failures.
    cases += [("hysteria2", 2, 1, 8192, "limit"),
              ("tuic", 2, 1, 65507, "limit"),
              ("hysteria2", 2, 1, 65507, "limit")]
    with (args.output / "results.jsonl").open("w") as output:
        for protocol, flows, rounds, size, kind in cases:
            for repetition in range(args.repetitions if kind == "comparison" else 1):
                modes = ("dedicated", "pooled") if repetition % 2 == 0 else ("pooled", "dedicated")
                for mode in modes:
                    command = [str(args.probe), protocol, mode, str(flows), str(rounds), str(size)]
                    with subprocess.Popen(command, text=True, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, start_new_session=True) as process:
                        try:
                            stdout, stderr = process.communicate(timeout=180)
                        except subprocess.TimeoutExpired:
                            # The probe owns a child peer; kill both on a stalled run.
                            os.killpg(process.pid, signal.SIGKILL)
                            stdout, stderr = process.communicate()
                            stderr += "\nprobe exceeded 180 seconds"
                        returncode = process.returncode
                    try:
                        row = json.loads(stdout)
                    except json.JSONDecodeError:
                        row = {"protocol": protocol, "mode": mode, "flows": flows,
                               "payload_bytes": size, "error": stdout}
                    row.update(kind=kind, repetition=repetition, exit_code=returncode,
                               diagnostics=stderr.strip())
                    rows.append(row)
                    output.write(json.dumps(row, sort_keys=True) + "\n")
                    output.flush()
                    print(f"{kind}: {protocol} {mode} flows={flows} bytes={size} exit={returncode}", flush=True)
    write_report(args.output, rows)
    failures = [r for r in rows if r["kind"] != "limit" and r["exit_code"] != 0]
    raise SystemExit(bool(failures))


def write_report(output, rows):
    report = ["# Local QUIC UDP pool probe", "", f"Host: {platform.platform()}", "",
              "Reproduce from the repository root (requires sing-box with QUIC, lsof and ps):", "",
              "```sh", "cargo build -p blackwire-transport --example quic_udp_pool_probe --release --locked",
              "python3 scripts/bench/quic_udp_pool.py --output /tmp/quic-udp-pool", "```", "",
              "SING_BOX_BIN selects a peer executable; QUIC_PROBE_KEEP_PEER=1 retains peer logs/config.", "",
              "Fresh release process per row; alternating mode order. Medians of three runs by default.",
              "Loopback echo through sing-box; latency is per packet, no automatic retries.",
              "RSS includes allocator/runtime noise. Constructor TCP prewarm is excluded from socket deltas.",
              "Socket counts are local endpoints, not an independent packet-capture connection count.", "",
              "| Protocol | Flows | Mode | UDP sockets | Open ms | RSS delta KiB | Packet p95 ms | Received/sent |",
              "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |"]
    for protocol in ("tuic", "hysteria2"):
        for flows in (4, 32, 128):
            for mode in ("dedicated", "pooled"):
                group = [r for r in rows if r["kind"] == "comparison" and r["protocol"] == protocol
                         and r["flows"] == flows and r["mode"] == mode]
                def median(key):
                    values = [r[key] for r in group if r.get(key) is not None]
                    return f"{statistics.median(values):.3f}" if values else "n/a"
                report.append(f"| {protocol} | {flows} | {mode} | {median('new_udp_sockets')} | "
                              f"{median('flow_open_ms')} | {median('rss_delta_kib')} | "
                              f"{median('latency_p95_ms')} | {sum(r.get('received', 0) for r in group)}/"
                              f"{sum(r.get('sent', 0) for r in group)} |")
    supported = [r for r in rows if r["kind"] != "limit"]
    report += ["", f"Supported-case probe runs: {len(supported)}; failures: "
               f"{sum(r['exit_code'] != 0 for r in supported)}. "
               f"Exact replies: {sum(r.get('received', 0) for r in supported)}/"
               f"{sum(r.get('sent', 0) for r in supported)}.", "",
               "Supported boundaries: empty and 4,096-byte packets for both protocols; 8,192 bytes for TUIC.",
               "Every run checks a surviving flow after another is dropped, then local endpoint cleanup.",
               "Pooled TUIC also requires the peer's dissociated upstream port to become bindable within two seconds.",
               "The dedicated baseline records that check without requiring it; its peer upstream may remain bound.", "",
               "sing-box 1.13.13 uses sing-quic v0.6.1, whose Hysteria2 MaxUDPSize is 4,096 bytes:",
               "[peer source](https://github.com/SagerNet/sing-quic/blob/v0.6.1/hysteria2/internal/protocol/proxy.go).",
               "The 8,192-byte Hysteria2 limit probes return mismatched 4,096-byte replies in both modes.",
               "The 65,507-byte limit probes receive no replies in either mode. On this macOS host,",
               "a default UDP socket rejects that size with Message too long; environment.json records the control.",
               "Native protocol/reassembly tests cover the maximum size separately, without proving external support.", "",
               "Boundary/limit rows and cleanup results are preserved in results.jsonl.",
               "Limit failures are observations, not successful interop. No WAN, loss, privileged TUN",
               "capture, or other-platform performance conclusion follows from this fixture.", ""]
    (output / "summary.md").write_text("\n".join(report))


if __name__ == "__main__":
    main()
