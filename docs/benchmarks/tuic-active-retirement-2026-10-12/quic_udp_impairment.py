#!/usr/bin/env python3
"""Bounded, loopback-only QUIC network relay and external-peer impairment matrix."""
import argparse
import asyncio
import json
import hashlib
import os
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from tuic_reply_timeline import summarize as summarize_reply_timeline
from tuic_reply_timeline import summarize_request_path, summarize_client_queue, summarize_client_loss, summarize_fragment_cadence
from tuic_reply_timeline import summarize_socket_packets
from tuic_reply_timeline import summarize_peer_loss
from tuic_reply_timeline import summarize_peer_reply_congestion
from tuic_reply_timeline import summarize_confirmed_peer_drops


class Relay:
    def __init__(self, loop, peer, delay, drop_every, jitter=0.005, upstream_spacing=0, trace=None):
        self.loop, self.peer = loop, peer
        self.delay, self.drop_every = delay, drop_every
        self.jitter = jitter
        self.upstream_spacing = upstream_spacing
        self.trace = trace
        self.trace_records = 0
        self.next_upstream = {}
        self.last_forwarded = {}
        self.armed = False
        self.phase = "setup"
        self.clients = {}
        self.creating = set()
        self.initial = {}
        self.pending = set()
        self.stats = {key: 0 for key in (
            "up_packets", "down_packets", "up_dropped", "down_dropped",
            "queue_dropped", "socket_errors", "admission_dropped", "up_reordered", "down_reordered", "trace_dropped")}
        self.counts = {"up": 0, "down": 0}
        self.front = None

    def forward(self, data, direction, transport, destination=None):
        received_ns = time.time_ns()
        self.stats[f"{direction}_packets"] += 1
        ordinal = self.stats[f"{direction}_packets"]
        packet_hash = hashlib.sha256(data).hexdigest() if self.trace else None
        if self.armed:
            self.counts[direction] += 1
            if self.drop_every and self.counts[direction] % self.drop_every == 0:
                self.stats[f"{direction}_dropped"] += 1
                self.record(dict(stage="relay_drop", direction=direction, ordinal=ordinal,
                                 hash=packet_hash, phase=self.phase, time_ns=received_ns))
                return
        if len(self.pending) >= 4096:
            self.stats["queue_dropped"] += 1
            return
        # Alternating +/-5ms jitter can reorder encrypted QUIC packets.
        delay = self.delay + (self.jitter if self.stats[f"{direction}_packets"] % 2 else -self.jitter)
        key = (direction, transport, destination)
        self.record(dict(stage="relay_arrival", direction=direction, ordinal=ordinal,
                         hash=packet_hash, phase=self.phase, time_ns=received_ns))
        if direction == "up" and self.upstream_spacing:
            now = self.loop.time()
            admission = max(now, self.next_upstream.get(key, now))
            self.next_upstream[key] = admission + self.upstream_spacing
            delay = max(0, delay) + admission - now
        def send():
            self.pending.discard(handle)
            self.record(dict(stage="relay_forward", direction=direction, ordinal=ordinal,
                             hash=packet_hash, time_ns=time.time_ns()))
            if ordinal < self.last_forwarded.get(key, 0):
                self.stats[f"{direction}_reordered"] += 1
            self.last_forwarded[key] = max(ordinal, self.last_forwarded.get(key, 0))
            if destination is None:
                transport.sendto(data)
            else:
                transport.sendto(data, destination)
        handle = self.loop.call_later(max(0, delay), send)
        self.pending.add(handle)

    def record(self, event):
        if self.trace is None:
            return
        if self.trace_records >= 20000:
            self.stats["trace_dropped"] += 1
            return
        self.trace.write(json.dumps(event, sort_keys=True) + "\n")
        self.trace_records += 1

    def close(self):
        for handle in self.pending:
            handle.cancel()
        self.pending.clear()
        self.next_upstream.clear()
        self.last_forwarded.clear()
        for transport in self.clients.values():
            if transport is not None:
                transport.close()
        for task in self.creating:
            task.cancel()


class Backend(asyncio.DatagramProtocol):
    def __init__(self, relay, client):
        self.relay, self.client = relay, client

    def datagram_received(self, data, _address):
        self.relay.forward(data, "down", self.relay.front, self.client)

    def error_received(self, _error):
        self.relay.stats["socket_errors"] += 1


class Front(asyncio.DatagramProtocol):
    def __init__(self, relay):
        self.relay = relay

    def connection_made(self, transport):
        self.relay.front = transport

    def datagram_received(self, data, client):
        transport = self.relay.clients.get(client)
        if transport is None:
            if client in self.relay.clients:
                if len(self.relay.initial[client]) < 32:
                    self.relay.initial[client].append(data)
                else:
                    self.relay.stats["queue_dropped"] += 1
                return
            if len(self.relay.clients) >= 256:
                self.relay.stats["admission_dropped"] += 1
                return
            # One connected upstream socket per source preserves dedicated connections.
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            sock.connect(self.relay.peer)
            sock.setblocking(False)
            self.relay.clients[client] = None
            self.relay.initial[client] = [data]
            async def create():
                try:
                    transport, _ = await self.relay.loop.create_datagram_endpoint(
                        lambda: Backend(self.relay, client), sock=sock)
                except BaseException:
                    sock.close()
                    raise
                self.relay.clients[client] = transport
                for packet in self.relay.initial.pop(client):
                    self.relay.forward(packet, "up", transport)
            task = self.relay.loop.create_task(create())
            self.relay.creating.add(task)
            task.add_done_callback(self.relay.creating.discard)
            return
        self.relay.forward(data, "up", transport)

    def error_received(self, _error):
        self.relay.stats["socket_errors"] += 1


class Control(asyncio.DatagramProtocol):
    def __init__(self, relay):
        self.relay = relay

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, command, address):
        if command == b"arm":
            self.relay.counts = {"up": 0, "down": 0}
            self.relay.armed = True
            self.relay.phase = "measured"
        elif command == b"disarm":
            self.relay.armed = False
            self.relay.phase = "recovery"
        elif command == b"recovery":
            self.relay.phase = "recovery"
        elif command == b"settle":
            self.relay.armed = False
            self.relay.phase = "post_loss"
        else:
            return
        self.transport.sendto(command, address)


async def serve(args):
    loop = asyncio.get_running_loop()
    trace = args.trace_output.open("x", buffering=1) if args.trace_output else None
    relay = Relay(loop, ("127.0.0.1", args.peer), args.delay_ms / 1000, args.drop_every,
                  args.jitter_ms / 1000, args.upstream_spacing_ms / 1000, trace)
    front, _ = await loop.create_datagram_endpoint(lambda: Front(relay), local_addr=("127.0.0.1", args.front))
    control, _ = await loop.create_datagram_endpoint(lambda: Control(relay), local_addr=("127.0.0.1", args.control))
    stopped = asyncio.Event()
    loop.add_signal_handler(signal.SIGTERM, stopped.set)
    print("ready", flush=True)
    try:
        await stopped.wait()
    finally:
        relay.close()
        front.close()
        control.close()
        if trace:
            trace.close()
        print(json.dumps(dict(relay.stats, upstream_sockets=len(relay.clients))), flush=True)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def collect_peer_trace(diagnostics, destination):
    marker = "peer files retained: "
    paths = [line[len(marker):] for line in diagnostics.splitlines() if line.startswith(marker)]
    if len(paths) != 1:
        raise RuntimeError("missing retained peer directory")
    directory = Path(paths[0]).resolve()
    if directory.parent != Path(tempfile.gettempdir()).resolve() or not directory.name.startswith("blackwire-quic-probe-"):
        raise RuntimeError("unexpected retained peer directory")
    events = []
    history_events = []
    loss_events = []
    transport_drops = []
    for line in (directory / "peer.log").read_text().splitlines():
        if line.startswith("BW_TRACE "):
            events.append(json.loads(line[len("BW_TRACE "):]))
        elif line.startswith("BW_QUIC "):
            history_events.append(json.loads(line[len("BW_QUIC "):]))
        elif line.startswith("BW_PEER "):
            loss_events.append(json.loads(line[len("BW_PEER "):]))
        elif any(word in line for word in ("Dropping", "Discarding received DATAGRAM", "queue full")):
            transport_drops.append(line)
    if not events:
        raise RuntimeError("peer did not emit instrumented trace")
    destination.write_text("".join(json.dumps(event, sort_keys=True) + "\n" for event in events))
    destination.with_suffix(".drops.log").write_text("\n".join(transport_drops) + "\n")
    destination.with_suffix(".quic.jsonl").write_text(
        "".join(json.dumps(event, sort_keys=True) + "\n" for event in history_events))
    if loss_events:
        destination.with_suffix(".loss.jsonl").write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in loss_events))
    fragments = {}
    totals = {}
    counts = {}
    for event in events:
        stage = event["stage"]
        counts[stage] = counts.get(stage, 0) + 1
        if stage == "fragment":
            key = (event["assoc"], event["packet"])
            fragments.setdefault(key, set()).add(event["fragment"])
            totals[key] = event["total"]
        if stage in ("assembled", "delivered") and event["bytes"] == 4096 and not event.get("tag", "").startswith("ffffffff"):
            key = f"measured_{stage}"
            counts[key] = counts.get(key, 0) + 1
    # The traced matrix uses pooled mode only, with one connection and unique IDs.
    counts["incomplete_fragment_sets"] = sum(len(parts) != totals[key] for key, parts in fragments.items())
    counts["unique_fragments"] = sum(len(parts) for parts in fragments.values())
    counts["quic_duplicate_packet_drops"] = sum("duplicate packet" in line for line in transport_drops)
    counts["quic_datagram_queue_drops"] = sum("Discarding received DATAGRAM" in line for line in transport_drops)
    counts["quic_unpack_drops"] = sum("could not be unpacked" in line or "couldn't unpack" in line for line in transport_drops)
    checked = set()
    first_seen_check = {}
    counts["quic_below_history_floor"] = 0
    counts["quic_below_history_floor_first_seen"] = 0
    for event in history_events:
        if event["stage"] not in ("history_check", "below_history_floor"):
            continue
        key = (event["history"], event["packet"])
        if event["stage"] == "history_check":
            first_seen_check[key] = key not in checked
            checked.add(key)
        elif event["stage"] == "below_history_floor":
            counts["quic_below_history_floor"] += 1
            if first_seen_check.get(key, False):
                counts["quic_below_history_floor_first_seen"] += 1
    client_events = [json.loads(line[len("BW_CLIENT "):]) for line in diagnostics.splitlines()
                     if line.startswith("BW_CLIENT ")]
    destination.with_suffix(".client.jsonl").write_text(
        "".join(json.dumps(event, sort_keys=True) + "\n" for event in client_events))
    counts["reply_timing"], timing_rows = summarize_reply_timeline(events, history_events, client_events)
    if loss_events:
        counts["loss"] = summarize_peer_loss(loss_events)
        counts["reply_congestion"] = summarize_peer_reply_congestion(timing_rows, loss_events)
    destination.with_suffix(".timing.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in timing_rows))
    shutil.rmtree(directory)
    return counts


def matrix(args):
    if args.summarize_only:
        rows = [json.loads(line) for line in (args.output / "results.jsonl").read_text().splitlines()]
        write_report(args, rows)
        return
    args.output.mkdir(parents=True, exist_ok=True)
    rows = []
    with (args.output / "results.jsonl").open("w") as output:
        for protocol in (("tuic",) if args.isolate else ("tuic", "hysteria2")):
            profiles = (("delay-jitter", 0), ("delay-jitter-loss", 50))
            if args.diagnostic:
                profiles = (("delay-jitter", 0),)
            if args.isolate:
                profiles = (("delay-only", 0), ("reorder-only", 0), ("delay-jitter", 0))
                if args.include_loss:
                    profiles += (("delay-jitter-loss", 50),)
            for profile, drop_every in profiles:
                for mode in ("dedicated", "pooled"):
                    if args.diagnostic and mode != "pooled":
                        continue
                    for size in (64, 4096):
                        if args.isolate and size != 4096:
                            continue
                        if args.diagnostic and size != 4096:
                            continue
                        peer, front, control = free_port(), free_port(), free_port()
                        command = [sys.executable, __file__, "relay", "--peer", str(peer),
                                   "--front", str(front), "--control", str(control), "--drop-every", str(drop_every)]
                        delay_ms = 0 if profile == "reorder-only" else 25
                        jitter_ms = 0 if profile == "delay-only" else 5
                        command += ["--delay-ms", str(delay_ms), "--jitter-ms", str(jitter_ms)]
                        command += ["--upstream-spacing-ms", str(args.upstream_spacing_ms)]
                        if args.peer_trace or args.relay_trace:
                            command += ["--trace-output", str((args.output / f"relay-{protocol}-{mode}-{profile}-{size}.jsonl").resolve())]
                        with subprocess.Popen(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as relay:
                            if relay.stdout.readline().strip() != "ready":
                                raise RuntimeError("relay failed to start")
                            env = dict(os.environ, QUIC_PROBE_PEER_PORT=str(peer),
                                       QUIC_PROBE_SERVER_ADDR=f"127.0.0.1:{front}",
                                       QUIC_PROBE_CONTROL_ADDR=f"127.0.0.1:{control}",
                                       QUIC_PROBE_NETWORK=profile,
                                       QUIC_PROBE_REPLY_TIMEOUT_MS=str(args.reply_timeout_ms))
                            if args.isolate:
                                env["QUIC_PROBE_DIAGNOSTICS"] = "1"
                            env["QUIC_PROBE_MAX_IN_FLIGHT"] = str(args.max_in_flight)
                            env["QUIC_PROBE_ADMISSION_DEADLINE"] = "1" if args.admission_deadline else "0"
                            env["QUIC_PROBE_SUSTAINED_LOSS"] = "1" if args.sustained_loss and drop_every else "0"
                            env["QUIC_PROBE_FULL_SIZE_RECOVERY"] = "1" if args.full_size_recovery else "0"
                            env["QUIC_PROBE_RECOVERY_ROUNDS"] = str(args.recovery_rounds)
                            env["QUIC_PROBE_HANDLER_HANDOVER"] = "1" if args.handler_handover else "0"
                            env["QUIC_PROBE_APPLICATION_RELOAD"] = "1" if args.application_reload else "0"
                            env["QUIC_PROBE_SUBMISSION_ORDER"] = args.submission_order
                            if args.application_reload:
                                env["QUIC_PROBE_TIMELINE"] = "1"
                            env["QUIC_PROBE_PEER_CONGESTION"] = args.peer_congestion
                            if args.peer_trace:
                                env["QUIC_PROBE_KEEP_PEER"] = "1"
                                env["QUIC_PROBE_TIMELINE"] = "1"
                            if drop_every:
                                env["QUIC_PROBE_ALLOW_LOSS"] = "1"
                            else:
                                env.pop("QUIC_PROBE_ALLOW_LOSS", None)
                            try:
                                with subprocess.Popen([str(args.probe), protocol, mode, str(args.flows), "8", str(size)],
                                                      text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                      start_new_session=True, env=env) as probe:
                                    try:
                                        stdout, stderr = probe.communicate(timeout=180)
                                    except subprocess.TimeoutExpired:
                                        os.killpg(probe.pid, signal.SIGKILL)
                                        stdout, stderr = probe.communicate()
                                        stderr += "\nprobe timeout"
                                    try:
                                        row = json.loads(stdout)
                                    except json.JSONDecodeError:
                                        row = {"error": stdout}
                                    row.update(protocol=protocol, mode=mode, payload_bytes=size,
                                               profile=profile, exit_code=probe.returncode, diagnostics=stderr.strip())
                            finally:
                                relay.terminate()
                                stats, errors = relay.communicate(timeout=5)
                            row["relay"] = json.loads(stats.strip())
                            row["relay_errors"] = errors.strip()
                            if args.peer_trace:
                                row["peer_trace"] = collect_peer_trace(row["diagnostics"],
                                    args.output / f"peer-{protocol}-{mode}-{profile}-{size}.jsonl")
                                stem = args.output / f"peer-{protocol}-{mode}-{profile}-{size}"
                                def read_trace(path):
                                    return [json.loads(line) for line in path.read_text().splitlines()]
                                row["request_path"], path_rows = summarize_request_path(
                                    read_trace(stem.with_suffix(".jsonl")), read_trace(stem.with_suffix(".quic.jsonl")),
                                    read_trace(stem.with_suffix(".client.jsonl")),
                                    read_trace(args.output / f"relay-{protocol}-{mode}-{profile}-{size}.jsonl"))
                                quinn_events = [json.loads(line[len("BW_QUINN "):]) for line in row["diagnostics"].splitlines()
                                                if line.startswith("BW_QUINN ")]
                                if quinn_events:
                                    row["client_queue"], path_rows = summarize_client_queue(path_rows, quinn_events)
                                    row["client_loss"] = summarize_client_loss(quinn_events)
                                    row["fragment_cadence"] = summarize_fragment_cadence(quinn_events)
                                    stem.with_suffix(".quinn.jsonl").write_text(
                                        "".join(json.dumps(event, sort_keys=True) + "\n" for event in quinn_events))
                                socket_events = [json.loads(line[len("BW_SOCKET "):]) for line in row["diagnostics"].splitlines()
                                                 if line.startswith("BW_SOCKET ")]
                                if socket_events:
                                    row["socket_packets"] = summarize_socket_packets(socket_events,
                                        read_trace(args.output / f"relay-{protocol}-{mode}-{profile}-{size}.jsonl"))
                                    stem.with_suffix(".socket.jsonl").write_text(
                                        "".join(json.dumps(event, sort_keys=True) + "\n" for event in socket_events))
                                stem.with_suffix(".request-path.jsonl").write_text(
                                    "".join(json.dumps(item, sort_keys=True) + "\n" for item in path_rows))
                                row["frame_transmission_gap"] = (
                                    row["diagnostic_counters"]["pool_wire_tx"]
                                    - row["diagnostic_counters"]["pool_quic_tx_frames"])
                                loss_file = stem.with_suffix(".loss.jsonl")
                                if loss_file.exists():
                                    row["confirmed_peer_drops"], confirmed_rows = summarize_confirmed_peer_drops(
                                        read_trace(loss_file), read_trace(args.output / f"relay-{protocol}-{mode}-{profile}-{size}.jsonl"))
                                    stem.with_suffix(".confirmed-drops.jsonl").write_text(
                                        "".join(json.dumps(item, sort_keys=True) + "\n" for item in confirmed_rows))
                            if args.admission_deadline and not row.get("deadline_includes_admission"):
                                row["error"] = "probe did not enable the requested admission deadline"
                                row["exit_code"] = row["exit_code"] or 1
                            if args.handler_handover and not row.get("handler_handover"):
                                row["error"] = "probe did not enable the requested handler handover"
                                row["exit_code"] = row["exit_code"] or 1
                            if row.get("submission_order", "forward") != args.submission_order or (args.application_reload and not row.get("application_reload")):
                                row["error"] = "probe did not enable the requested reload/submission mode"
                                row["exit_code"] = row["exit_code"] or 1
                            if ((args.full_size_recovery and row.get("recovery_payload_bytes") != 4096)
                                    or (args.sustained_loss and drop_every and not row.get("sustained_loss"))
                                    or (args.recovery_rounds != 1 and len(row.get("recovery_round_received", [])) != args.recovery_rounds)):
                                row["error"] = "probe did not enable the requested recovery mode"
                                row["exit_code"] = row["exit_code"] or 1
                            rows.append(row)
                            output.write(json.dumps(row, sort_keys=True) + "\n")
                            output.flush()
                            print(f"{protocol} {mode} {profile} bytes={size}: "
                                  f"{row.get('received')}/{row.get('sent')} exit={row['exit_code']}", flush=True)
    write_report(args, rows)
    raise SystemExit(any(r["exit_code"] or r["relay_errors"] or r["relay"].get("trace_dropped", 0) or r["relay"]["queue_dropped"]
                         or r["relay"]["socket_errors"] or r["relay"]["admission_dropped"] for r in rows))


def write_report(args, rows):
    options = f" --reply-timeout-ms {args.reply_timeout_ms}" if args.reply_timeout_ms != 1000 else ""
    if args.max_in_flight != 16:
        options += f" --max-in-flight {args.max_in_flight}"
    if args.flows != 16:
        options += f" --flows {args.flows}"
    if args.admission_deadline:
        options += " --admission-deadline"
    if args.sustained_loss:
        options += " --sustained-loss"
    if args.full_size_recovery:
        options += " --full-size-recovery"
    if args.recovery_rounds != 1:
        options += f" --recovery-rounds {args.recovery_rounds}"
    if args.handler_handover:
        options += " --handler-handover"
    if args.application_reload:
        options += " --application-reload"
    if args.submission_order != "forward":
        options += f" --submission-order {args.submission_order}"
    if args.upstream_spacing_ms:
        options += f" --upstream-spacing-ms {args.upstream_spacing_ms}"
    if args.peer_congestion != "cubic":
        options += f" --peer-congestion {args.peer_congestion}"
    if args.diagnostic:
        options += " --diagnostic"
    if args.isolate:
        options += " --isolate"
    if args.peer_trace:
        options += " --peer-trace"
    if args.include_loss:
        options += " --include-loss"
    summary = ["# Simulated network QUIC UDP validation", "",
               f"{args.flows} open flows, at most {args.max_in_flight} concurrent measured exchanges, eight rounds; fresh process per case.",
               "sing-box peer on loopback. Admission limits offered load; they do not pace individual fragments.",
               "Admission wait shares the deadline: " + str(bool(rows and all(r.get('deadline_includes_admission') for r in rows))) + ".",
               f"Recovery: {args.recovery_rounds} rounds, " + ("4096-byte" if args.full_size_recovery else "small") + " payloads, full flow concurrency.",
               f"Handler handover: {args.handler_handover}; old/new halves share measured admission when enabled.",
               f"Application hot reload: {args.application_reload}; submission order: {args.submission_order}.",
               f"Upstream encrypted UDP spacing: {args.upstream_spacing_ms}ms per client, before jitter; downstream is unchanged.",
               f"TUIC peer congestion algorithm: {args.peer_congestion}; client congestion policy unchanged.",
               "Combined profiles use 25ms delay each direction with alternating +/-5ms jitter.",
               "Delay-only disables jitter; reorder-only alternates 0/5ms forwarding delay.",
               "Loss profiles drop every",
               "50th encrypted QUIC packet per direction during measured traffic" + (" and recovery; a final full-concurrency round follows with drops disabled." if args.sustained_loss else "; recovery disables intentional loss."),
               "Setup has no intentional drops; delay/jitter continue. No application UDP replay.",
               f"Deadline: {args.reply_timeout_ms}ms; " + (
                   "send and receive share one budget. " if rows and all(r.get('deadline_includes_send') for r in rows)
                   else "legacy or mixed probe accounting; inspect deadline_includes_send per row. ") +
               "Timeout failures are retained, including no-loss cases.", "",
               "| Protocol | Mode | Profile | Bytes | Exact replies/sent | Packet p95 ms | Injected drops up/down | Exit |",
               "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |"]
    for r in rows:
        p95 = r.get("latency_p95_ms")
        summary.append(f"| {r['protocol']} | {r['mode']} | {r['profile']} | {r['payload_bytes']} | "
                       f"{r.get('received')}/{r.get('sent')} | {p95:.2f} | "
                       f"{r['relay']['up_dropped']}/{r['relay']['down_dropped']} | {r['exit_code']} |"
                       if p95 is not None else f"| {r['protocol']} | {r['mode']} | {r['profile']} | {r['payload_bytes']} | failed | n/a | n/a | {r['exit_code']} |")
    summary += ["", "QUIC datagrams are unreliable and congestion-controlled; fragmented packets amplify losses.",
                "See [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4).",
                "Received counts include only exact replies before the deadline; percentiles exclude timeouts.",
                "Injector counters do not detect kernel, peer, or transport drops. No-loss failures remain open findings.",
                "Successful cases require warmup, continued traffic after loss, survivor traffic after",
                "another flow drops, TUIC pooled dissociation and local socket cleanup. This fixture",
                "does not establish real WAN, privileged TUN, path migration, or platform behavior.", "",
                "Reproduce: build the release quic_udp_pool_probe, then run", "",
                "```sh", f"python3 scripts/bench/quic_udp_impairment.py matrix{options} --output /tmp/quic-impairment", "```", ""]
    (args.output / "summary.md").write_text("\n".join(summary))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    relay = commands.add_parser("relay")
    relay.add_argument("--delay-ms", type=float, default=25)
    relay.add_argument("--jitter-ms", type=float, default=5)
    relay.add_argument("--upstream-spacing-ms", type=int, choices=range(0, 6), default=0)
    relay.add_argument("--trace-output", type=Path)
    for option in ("peer", "front", "control", "drop-every"):
        relay.add_argument(f"--{option}", type=int, required=True)
    run = commands.add_parser("matrix")
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--probe", type=Path, default=Path("target/release/examples/quic_udp_pool_probe"))
    run.add_argument("--reply-timeout-ms", type=int, choices=range(1, 10001), default=1000, metavar="1..10000")
    run.add_argument("--summarize-only", action="store_true")
    run.add_argument("--diagnostic", action="store_true", help="only pooled 4KiB delay cases")
    run.add_argument("--flows", type=int, choices=range(2, 257), default=16, metavar="2..256",
                     help="number of open UDP flows; eight measured rounds per flow")
    run.add_argument("--max-in-flight", type=int, choices=range(1, 257), default=None, metavar="1..256",
                     help="diagnostic measured exchange admission; does not change production policy")
    run.add_argument("--admission-deadline", action="store_true",
                     help="include admission wait in the probe deadline; requires an updated probe")
    run.add_argument("--sustained-loss", action="store_true", help="keep intentional drops through recovery, then test after drops stop")
    run.add_argument("--full-size-recovery", action="store_true", help="4096-byte recovery payloads with reserved tags")
    run.add_argument("--recovery-rounds", type=int, choices=range(1, 9), default=1)
    run.add_argument("--handler-handover", action="store_true", help="retain half the leases after handler replacement; cancel a blackhole setup")
    run.add_argument("--application-reload", action="store_true", help="use the core probe to apply a live routing configuration reload")
    run.add_argument("--submission-order", choices=("forward", "reverse", "rotate"), default="forward")
    run.add_argument("--upstream-spacing-ms", type=int, choices=range(0, 6), default=0,
                     help="diagnostic relay spacing before jitter; not production fragment pacing")
    run.add_argument("--peer-congestion", choices=("cubic", "new_reno", "bbr"), default="cubic",
                     help="diagnostic TUIC peer setting; does not change client policy")
    run.add_argument("--isolate", action="store_true", help="TUIC 4KiB dedicated/pooled delay-only, reorder-only and combined")
    run.add_argument("--peer-trace", action="store_true", help="collect logs from instrumented SING_BOX_BIN (requires --isolate --diagnostic)")
    run.add_argument("--relay-trace", action="store_true", help="retain raw encrypted relay events without single-connection correlation")
    run.add_argument("--include-loss", action="store_true", help="append an intentional-drop case to the isolated matrix")
    args = parser.parse_args()
    if args.command == "matrix":
        if args.max_in_flight is None:
            args.max_in_flight = args.flows
        if args.max_in_flight > args.flows:
            parser.error("--max-in-flight cannot exceed --flows")
    if args.command == "matrix" and args.peer_trace and not (args.isolate and args.diagnostic):
        parser.error("--peer-trace requires --isolate --diagnostic")
    if args.command == "matrix" and args.relay_trace and not (args.isolate and args.diagnostic):
        parser.error("--relay-trace requires --isolate --diagnostic")
    if args.command == "matrix" and args.include_loss and not args.isolate:
        parser.error("--include-loss requires --isolate")
    if args.command == "matrix" and args.sustained_loss and not args.include_loss:
        parser.error("--sustained-loss requires --include-loss")
    if args.command == "matrix" and args.handler_handover and (not (args.isolate and args.diagnostic) or args.flows % 2):
        parser.error("--handler-handover requires --isolate --diagnostic and an even flow count")
    if args.command == "matrix" and args.handler_handover and args.peer_trace:
        parser.error("handler handover cannot use the single-connection peer trace correlator")
    if args.command == "matrix" and args.application_reload and not args.handler_handover:
        parser.error("--application-reload requires --handler-handover")
    if args.command == "matrix" and args.peer_trace:
        manifest = args.probe.resolve().parent / "sources.json"
        if manifest.exists():
            cap = json.loads(manifest.read_text()).get("pool_associations_per_generation", 256)
            if args.flows > cap:
                parser.error("multiple generations cannot use the single-connection peer trace correlator")
    if args.command == "relay":
        asyncio.run(serve(args))
    else:
        matrix(args)


if __name__ == "__main__":
    main()
