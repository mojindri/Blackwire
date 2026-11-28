# Real database structural handover under active loss

The actual MySQL/CLI activation path preserves observed retained flows and
revision markers across successful replacement, failed activation and rollback.
The complete correctness gate still fails: retired peer UDP upstreams do not all
release within five seconds, including in the no-loss control. Loss also causes
full-size request/reply deadlines to fail. All native failure exits are retained.

Ordinary VLESS UDP was bypassing the dispatcher and connecting directly to its
request destination. The fixture's encrypted-traffic check exposed that bypass.
The inbound now prepares the selected UDP route, opens its session, and pins it
for the association. It preserves independent send/receive, extra/empty replies,
user bandwidth accounting and framing. Missing session support returns an error;
it cannot silently fall back to a direct socket. The existing TLS/Reality test
server now uses its own direct dispatcher, separate from the client proxy.

## Fixture and scope

- Disposable MySQL 8.4 container, bound only to localhost, migrated through the
  real CLI. The runner never connects to an existing database.
- Real debug `blackwire run` binary and its one-second reconciliation loop;
  installed, unmodified sing-box 1.13.13. Binary hashes and peer build metadata
  are in `manifest.json` and individual `results.json` files.
- Four historical configurations imported before runtime startup. Each transition
  uses `blackwire db rollback REVISION`, creating and publishing an immutable
  desired revision in one store transaction. Live traffic never sees intermediate
  fixture-import writes.
- Eight authenticated VLESS UDP flows, explicit TUIC pooling, 4,096-byte packets.
  Seven background flows continue exchanging packets across revision publication.
  A separate original flow sends a packet that the echo peer confirms and holds
  until the activation/failure marker is observed; then the peer releases it.
- Listener ports and outbound tags change for structural replacement. An occupied
  third-party TCP port exercises the exclusive-bind retry and last-known-good restoration
  path. Invalid metrics configuration exercises runtime-service rejection. This
  does not force a successful privileged exclusive-resource handover followed by
  runtime-service failure; the earlier CLI unit test models that released slot.
- Encrypted relay: 20ms +/-5ms per direction; every 50th armed packet per direction
  drops throughout the active-loss phases. The no-loss control retains identical
  delay/jitter but disables configured drops. No packet-level automatic retries.
  Fresh-flow probes may submit up to eight distinct tagged requests; each timeout
  is recorded. Held replies are released once and are never resent.
- Full-size recovery covers every retained/fresh flow after drops stop. Cleanup
  checks peer upstream ports while both the peer and proxy are still running.
  Relay limits remain 256 client sockets, 4,096 scheduled packets and 20,000 trace
  records. The complete runs hit none of these resource limits.

This is a correctness fixture with debug logging, not a throughput comparison,
WAN/path-migration experiment or privileged TUN test. Other legacy UDP consumers,
including SOCKS UDP, still require their own routing audit.

## Complete observations

| Case | Completed revision phases | Held full-size replies | Background replies | Full-size post-loss recovery | Cleanup | Native exit |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| `active-loss` | 4 | 4/4 | 90/103; 13 one-second misses | All 12 flows | First checked unreleased port times out; remaining ports not exhaustively checked | 1 |
| `no-loss-control` | 4 | 4/4 | 91/91 | All 12 flows | 9/12 ports release; 3 remain bound after five seconds | 1 |

Both complete runs observe four relay client-source endpoints. This is a source
socket observation, not independent QUIC CID tracing. Each phase confirms the
original peer association stays unchanged, a fresh flow can exchange full-size
traffic, and failed desired revisions leave the active marker unchanged.

In the active-loss case, raw traces record **2 / 5 / 2 / 3** drops between the
confirmed held-request receipt and observation of the activation/failure marker
for replacement / bind failure / service failure / rollback. Thus packet drops
actually occur inside those boundaries, rather than only after handover. The
marker observation is a polling timestamp, not an exact runtime swap timestamp.
Both complete cases have zero relay queue drops, socket errors, admission drops
and trace-capacity drops.

The database progression in both complete cases is:

| Transition | Desired | Active | State |
| --- | ---: | ---: | --- |
| Initial startup | 33 | 33 | active |
| Replacement | 34 | 34 | active |
| Failed listener bind | 35 | 34 | failed, error recorded |
| Failed runtime services | 36 | 34 | failed, error recorded |
| Rollback to original snapshot | 37 | 37 | active |

The no-loss control separates cleanup from configured packet loss: all traffic
checks pass, but the whole run fails cleanup. Source inspection shows retired
TUIC generations abort their control task on drop; the final session queues a
Dissociate command immediately before releasing its generation reference. A
race between those operations is a candidate explanation, **not a proven root
cause**. Next work must verify and fix bounded control draining/retirement, then
repeat this fixture. Increasing the timeout or stopping the peer first would not
establish the required cleanup contract.

## Other failures retained

- `fresh-timeout`: the first full-size fresh-flow reply misses its five-second
  deadline after successful activation. The original runner stops before adding
  its first completed phase row. This is not a successful case.
- `held-timeout`: replacement and both rejection phases complete, with three
  returned held replies. Rollback's held reply misses its five-second deadline;
  cleanup and final recovery are not reached.
- `receipt-timeout`: background replies are 219/260, with 35 deadline misses and
  six unfinished exchanges canceled on failure. The first held request never
  reaches the peer within the setup limit, so no revision phase is validated.
- `pre-fix-bypass`: 3,054/3,054 background exchanges bypass TUIC. The loss-evidence
  guard fails because no encrypted packet drop is observed. Its preliminary
  “initial TUIC routes” label is not valid evidence; the current runner additionally
  requires observed up/down encrypted traffic before adding that check.
- `rsa-setup-original`, `rsa-setup`: RSA fixture certificates fail the cryptographic
  handshake before UDP warmup. Subsequent runs use an ephemeral P-256 certificate.
  These are setup failures, excluded from lifecycle claims. The original setup
  attempt's cleanup exception prevented a result JSON; its logs/config remain,
  and its owned container was removed manually. Later runner cleanup records
  failures despite a reset client stream.

The runner evolved during fixture setup. `runner.py.snapshot` is the final
runner; raw earlier artifacts remain observations, not controlled comparisons
between runner versions. `analyze.py` independently checks recorded revision
markers, held-request boundaries and encrypted drops; `evidence.json` retains
partial/missing results and overall native failures separately.

## Validation and reproduction

Final scoped checks passed: **36 VLESS protocol tests, two core tests and one
VLESS UDP integration test** (39 total). The existing core test includes
TLS/Reality, ordinary/Vision UDP, IPv4/IPv6, and extra/empty replies. One external
core test stays ignored. The CLI binary builds, scoped Clippy passes with warnings
denied, and diff checks pass. No full production suite pass is claimed.

From the repository root, with Docker/MySQL 8.4, OpenSSL and a QUIC-capable peer:

```sh
cargo build -p blackwire --bin blackwire
python3 scripts/bench/quic_udp_revision_handover.py \
  --output /tmp/blackwire-revision-reproduce \
  --peer /opt/homebrew/bin/sing-box
python3 scripts/bench/quic_udp_revision_handover.py \
  --output /tmp/blackwire-revision-control-reproduce --drop-every 0 \
  --peer /opt/homebrew/bin/sing-box
python3 docs/benchmarks/tuic-revision-handover-2026-10-11/analyze.py
```

Each output directory must be new. Native exit 1 is expected while these gates
fail; do not discard it. The runner removes its own container/processes and
fixture private key. Historical raw peer configs refer to their original
scratch directories; rerunning the fixture generates new ports/certificates.

Production admission and pacing remain unchanged. The pool stays opt-in and
its dedicated-connection default remains in place. The structural cleanup,
loss/reply reliability, other UDP consumers, WAN and TUN gates remain open.
