# TUIC final-lease retirement during active loss — 2026-10-12

The private peer cleanup fix frees all eleven retired peer ports while loss
remains armed. Both installed unmodified-peer cases leave one port bound. All
four release the three retired Blackwire endpoints. This completes the bounded
teardown experiment; unmodified-peer certification and strict reply deadlines
remain open.

| Case | Retired peer ports freed | Local endpoints freed | Retirement drops (forced) | Held replies | Background replies | Final cleanup | Native exit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Private forced | 11/11 | 3/3 | 9 (6) | 3/4 | 154/180 | Pass | 1 |
| Private periodic | 11/11 | 3/3 | 2 (0) | 4/4 | 93/108 | Pass | 1 |
| Stock forced | 10/11 | 3/3 | 12 (6) | 4/4 | 94/114 | Fail | 1 |
| Stock periodic | 10/11 | 3/3 | 6 (0) | 4/4 | 135/156 | Fail | 1 |

## Fixture and bounds

Each case uses disposable MySQL 8.4, actual CLI revision publication/reconciliation,
VLESS UDP through the configured opt-in TUIC pool, the prior bounded-retirement
implementation, and full-size 4,096-byte datagrams. Replacement, listener-bind
rejection/restoration, runtime-service rejection and rollback all complete with
the expected database markers. The original held association remains stable.
Three prior instances are retained by eleven flows; the fourth, current instance
keeps one flow alive. The old flows close while periodic encrypted packet loss
remains armed (every 50th packet per direction), with 20ms delay and +/-5ms jitter.

Forced cases additionally drop the next encrypted packet once in each direction
for each of the three retired endpoints. All six targets are consumed. The raw
traces identify source/direction and ordinal, but are not decrypted: individual
Dissociate or ACK frames and retransmission identities are not established here.
Periodic-only cases prove loss within the retirement window, without assigning
those drops to a particular retiring endpoint.

Peer-port bind probes share a five-second deadline. Local endpoint polling has
a separate six-second cap. PID-scoped lsof inventories prove all three old local
ports present before and absent after teardown, while the current endpoint stays
bound. Driver assertions require both owned processes alive before and after the
armed window. No peer or proxy stop is used to satisfy a release check. Both
stock cases retain one old peer port after the final post-loss bind probes too.

## Failures retained

All four cases miss one-second background reply deadlines (26/15/20/21 misses).
Private forced also misses the bind-failure held reply; stock periodic retries
one setup timeout. Fresh-flow exchanges succeed in all four. The surviving current
flow recovers full size after drops stop; unlike the prior retirement report,
this recovery checkpoint covers one current flow because the eleven old flows
have already closed. All measured cases have zero relay queue/socket/admission/
trace-capacity errors and four relay upstream sockets. No native failure becomes
a passing overall gate. Only private periodic passes the lifecycle gate; neither
private case certifies an unmodified peer.

An earlier stock forced attempt exits during `db init` with MySQL TCP EOF before
traffic or handover. Its raw result is retained under `excluded-mysql-startup` and
excluded from lifecycle comparisons. Readiness now uses TCP 127.0.0.1:3306 rather
than the Unix socket, which could briefly answer from MySQL's temporary init
server. The first private run predates that setup-only adjustment. The final
driver snapshot, source hashes and this limitation are recorded in manifest.json.

## Validation and reproduction

Twenty-four scoped Python tests pass: three retirement evidence tests and the
existing twenty-one impairment tests. Run the retained `analyze.py` to audit raw
state markers, timestamps, original associations, local inventories, drops,
forced source/direction pairs, full-size recovery and preserved failure flags.
Its output is audit.json. This is artifact verification, not a traffic-suite pass.
No Rust suite is rerun for this driver/report change.

Use `python3 scripts/bench/quic_udp_revision_handover.py --output <directory>
--retire-under-loss` for periodic loss; add `--force-retirement-drops` for targeted
retired-source loss. Private cases also use `--peer
/tmp/blackwire-peer-cleanup-20261012/sing-box-cleanup`, built using the prior
[cleanup regression and builder](../tuic-retirement-2026-10-12/summary.md).
The stock peer is installed sing-box 1.13.13. Raw results preserve binary hashes;
all four reuse one Blackwire binary. Different private peer build tags/toolchains
prevent treating this as a performance A/B. Builds/tests do not overlap measured
traffic. Certificate keys are excluded from retained artifacts.

No production pacing, admission limiter or default change follows this experiment.
Pooling remains opt-in. Client and client-release work are deferred at the user's
request; shared core/server transport and external test-peer work remain active.
