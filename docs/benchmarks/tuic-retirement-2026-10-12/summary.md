# Bounded TUIC retirement and peer cleanup identity

Blackwire now drains final Dissociate commands before releasing a retired TUIC
generation. A separate cleanup-identity bug is confirmed in the installed peer's
sing-quic v0.6.1 source. The private peer with that fix releases all twelve upstream
ports in both complete fixtures. The unmodified peer still has intermittent
cleanup failures, and strict reply deadlines under loss remain failing gates.

## Blackwire change

The final lease previously queued its Dissociate command immediately before
releasing the generation. Generation drop aborted the control sender and closed
the endpoint, so the final command could disappear. The existing control worker
now retains an `Arc<ConnectionOwner>` and its original endpoint reservation while
it drains the closed control channel. It never retains Generation or an inbound
handler. The UDP reader still aborts immediately when the generation disappears.

Dissociate streams are finished and their FIN/data acknowledgements awaited.
Acknowledgements use an inline `FuturesUnordered`, with at most 256 outstanding;
there is no spawned task per command. The existing queue remains 256 commands.
The existing per-pool budget still allows at most eight endpoints, including
retiring/draining ones. ID-exhausted empty generations also use retirement rather
than closing their connection before queued controls can drain.

Transport acknowledgement does not establish application processing. TUIC has no
application acknowledgement for Dissociate. The peer processes command streams
asynchronously and its connection-closed context can cancel them. A 250ms grace
after delivery gives those handlers time to run; it is included in the **five-second
overall retirement limit**, starting at generation drop. Connection loss or that
deadline terminates the worker. The reservation remains held through existing
QUIC endpoint draining afterward. This grace is a bounded interoperability measure,
not proof that an arbitrarily delayed peer has processed every command.

Three added native regressions cover:

1. All 256 leases disappearing in one scheduler turn: every unique Dissociate
   arrives before connection closure.
2. A peer delaying command processing by 100ms after transport receipt: connection
   closure does not cancel that processing.
3. An encrypted downstream blackhole after a peer-confirmed exchange: the endpoint
   remains reserved while acknowledgements are missing, prevents replacement
   admission, and eventually releases its worker and reservation within the bound.

The final **190 transport unit tests and two core pooling/reload tests pass**.
The nine TUIC pooling tests are included in those counts, not added again. The CLI
binary builds; scoped Clippy with warnings denied and diff checks pass. No full
workspace/production suite pass is claimed. Pool defaults and data pacing/admission
policy are unchanged.

## Confirmed peer bug

`service_packet.go` creates a UDP connection with a cleanup callback that reads
`message.sessionID` later. That message is returned to a shared pool after packet
consumption, then reset or reused. The callback can therefore delete another
association's map entry instead of the connection it belongs to. A later
Dissociate may no longer find the unrelated connection whose entry disappeared.

The regression invokes the actual `serverSession.handleUDPMessage`, consumes the
packet (returning the message to its pool), models reuse by another association,
then closes the original connection. The unchanged v0.6.1 source fails under
`go test -race`: **original present=true, unrelated present=false**. Capturing the
session ID by value before creating the callback passes the same test under the
race detector. This proves the identity bug independently of the live socket
observations; it does not instrument every stock-peer callback in those runs.

[peer-cleanup.patch](peer-cleanup.patch) contains the isolated fix.
`build_tuic_cleanup_peer.py` copies pinned modules into a fresh scratch workspace,
runs the failing baseline regression, applies the fix, runs the passing regression,
and builds a private peer. It does not edit module-cache source, change CUBIC/loss
thresholds, add pacing, or replace the installed executable. The private peer uses
`with_quic`; installed peer build tags differ and both build manifests are retained.
These are correctness probes, not controlled performance comparisons.

## Real MySQL/CLI fixture results

Each row starts a disposable MySQL 8.4 container and the actual `blackwire run`
reconciler. Four historical configurations are imported before runtime startup;
real atomic `db rollback` publications trigger replacement, a failed listener bind,
a failed runtime-service activation, and rollback. Eight original VLESS UDP flows
use explicit TUIC pooling. Seven send background traffic while the echo peer holds
a confirmed 4,096-byte reply from the original flow across each transition. Four
fresh flows are opened across the phases. All flows recover full-size after drops
stop, then peer ports are tested before either peer or proxy is stopped.

The no-loss control retains 20ms +/-5ms delay per direction. Loss rows additionally
drop every fiftieth armed encrypted packet per direction. Unique setup/fresh-flow
probes may be submitted when a prior probe misses; every miss is retained. Held
replies are released once, without resending. The final runner reports lifecycle,
cleanup and strict-deadline results separately, and exits nonzero for any failing
gate. Earlier run versions and native failures remain in their own directories.

| Case | Peer / client version | Background replies | Peer ports released | Native exit |
| --- | --- | ---: | ---: | ---: |
| `ack-only-control` | Unmodified / intermediate ACK-only retirement | 92/92 | 11/12 | 1 |
| `grace-control-failure` | Unmodified / final retirement with grace | 89/89 | 11/12 | 1 |
| `unmodified-control` | Unmodified / final retirement | 92/92 | 12/12 | 0 |
| `unmodified-loss` | Unmodified / final retirement | 88/105; 17 misses | 12/12 | 1 |
| `private-fixed-control` | Private callback fix / final retirement | 99/99 | 12/12 | 0 |
| `private-fixed-loss` | Private callback fix / final retirement | 74/88; 14 misses | 12/12 | 1 |

All six rows complete all four phases and deliver all four held full-size replies
through their original association. Fresh routes work. Failed desired revisions
retain active revision 34, with errors recorded; rollback activates revision 37.
Both loss rows pass lifecycle and cleanup, but fail strict deadlines. The unmodified
loss case also records one fresh-flow request timeout. Neither loss exit is erased.

Raw traces show **3/3/2/3** drops between held-request receipt and marker observation
in the unmodified loss case, and **2/3/2/3** in the private-fixed loss case. Every row
has four relay client-source endpoints and zero relay queue, socket, admission or
trace-capacity errors. `analyze.py` checks the recorded markers and boundaries
independently; its positive phase audit does not override a negative native exit.
Binary/source hashes, exact build metadata, configs, logs and encrypted traces are
retained. Fixture private keys are excluded.

The live fixture closes the final leases **after post-loss recovery, with drops
disarmed**. Retirement with entirely missing control acknowledgements is covered
by the native blackhole regression, not by an external-peer final-teardown run
while drops remain armed. Local socket snapshots are diagnostic only; a current
instance may retain its idle cached endpoint, and retiring endpoints may still be
inside the short grace/drain interval when the peer-port snapshot is taken.

## Reproduce

From the repository root, with Docker, OpenSSL, lsof, Go and a QUIC-capable peer:

```sh
cargo test -p blackwire-transport --lib -- --test-threads=1
cargo test -p blackwire-core quic_udp_pool_tests -- --test-threads=1
cargo build -p blackwire --bin blackwire
cargo clippy -p blackwire --bin blackwire --tests -- -D warnings
python3 scripts/bench/build_tuic_cleanup_peer.py --output /tmp/tuic-cleanup-peer-reproduce
python3 scripts/bench/quic_udp_revision_handover.py \
  --output /tmp/tuic-retirement-stock-control --drop-every 0
python3 scripts/bench/quic_udp_revision_handover.py \
  --output /tmp/tuic-retirement-stock-loss
python3 scripts/bench/quic_udp_revision_handover.py \
  --output /tmp/tuic-retirement-fixed-control --drop-every 0 \
  --peer /tmp/tuic-cleanup-peer-reproduce/sing-box-cleanup
python3 scripts/bench/quic_udp_revision_handover.py \
  --output /tmp/tuic-retirement-fixed-loss \
  --peer /tmp/tuic-cleanup-peer-reproduce/sing-box-cleanup
python3 docs/benchmarks/tuic-retirement-2026-10-12/analyze.py
```

Output directories must be new. The builder expects and records the pinned
baseline regression failure. Loss fixtures and intermittent unmodified-peer
cleanup failures can exit 1; preserve those exits and raw evidence. The runner
owns and removes its isolated container/processes and private fixture key.

Blackwire's bounded retirement implementation and the isolated peer fix are
reviewable. Certification against unmodified peers, final teardown while loss is
still armed, strict reply deadlines, WAN/TUN behavior and production admission
remain open. The dedicated-connection default remains unchanged.
