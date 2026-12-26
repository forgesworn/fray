# fray-netlab

A development tool, not published (`publish = false`). It puts delay, loss and a
rate cap between two Fray peers on loopback, measures what a game would feel,
and records baseline numbers. It uses Fray's public API only and changes no
behaviour of Fray.

Two parts:

- `shaper`: a UDP forwarder on loopback. A client dials its front address; it
  keeps one upstream socket for each client, so the host sees distinct peers.
- `probe`: a stand-in for a game. A dedicated host and N clients exchange lossy
  datagrams through the shaper and report what arrived and how old it was.

The probe's host and clients are real Fray handles (`host`, `join_addr`, or a
`Listener` for several rooms). The crate has no async runtime of its own: the
shaper and probe are std threads and std UDP sockets.

## Run it

```sh
# Each end keeps a temporary data directory; point TMPDIR somewhere with room
# if the system temporary directory is small.

# One run, one JSON line. Profiles: clean lan wifi mobile_mild mobile capped.
cargo run -p fray-netlab --release -- run --profile capped --seconds 10

# Run the same two-room Wi-Fi workload over each address family.
cargo run -p fray-netlab --release -- run --family ipv4 --rooms 2 --clients 8 --profile wifi --wait-ms 4 --stats-every-ms 1000
cargo run -p fray-netlab --release -- run --family ipv6 --rooms 2 --clients 8 --profile wifi --wait-ms 4 --stats-every-ms 1000

# The baseline scenarios (P0, P0-wait, P1, P2, P5, P6), 20 s each, one JSON
# object. `--only` matches ids by prefix, so `--only P0` runs P0-wait too.
cargo run -p fray-netlab --release -- baseline
cargo run -p fray-netlab --release -- baseline --only P0,P2 --seconds 5

# Two machines: a host here, a probe there. Round trip by echo, delay
# variation and delivered share; there is no shared clock, so no one-way figures.
cargo run -p fray-netlab --release -- host --port 47800
cargo run -p fray-netlab --release -- probe --addr <host address>:47800 --token <token> --seconds 30
```

To run a real native game under the same link profiles, start its host on
this machine and put the shaper in front of its gameplay UDP port.

```sh
cargo run -p fray-netlab --release -- shape --addr 127.0.0.1:47800 --profile wifi
cargo run -p fray-netlab --release -- shape --addr '[::1]:47800' --profile wifi
```

The first JSON line includes an `addr` for the game clients to join. Keep
their original game credentials and use this address as the transport
endpoint. The shaper uses the target's address family on both legs. It
forwards each client's traffic separately and prints total packet counters
on an empty line or EOF on stdin before exiting. Send an `offline` or
`online` line to interrupt or restore traffic on the same sockets. Each
command prints an acknowledgement. Interrupted packets count as loss.
Use `down-offline` and `down-online` to interrupt only host-to-client traffic.
For example, on the starter's 20 Hz snapshot stream, wait for a settled
connection, send `down-offline`, wait 150 ms after the acknowledgement,
then send `down-online`. This models losing about three consecutive states
while client input keeps flowing. The first new snapshot after restoration
should advance the game without replaying the dropped snapshots. Compare
`--state-trace` on the starter host with `--report-json` on the joiner to
measure the gap, skipped ticks and recovery.
Use `--seed` to vary the link's random choices,
`--delay-ms` to override the base delay in each direction, and
`--down-kbit` to set the host-to-client rate cap per client.

`run` also takes `--rooms`, `--clients`, `--sleep-ms` or `--wait-ms`, `--down-bytes`,
`--down-hz`, `--up-bytes`, `--up-hz`, `--loss`, `--delay-ms` and
`--lossy-queue-bytes` (every end's `NetConfig::lossy_send_queue_bytes`; also on
`baseline`, `host` and `probe`). Defaults are
shooter-shaped: 1,000 bytes down and 100 bytes up, 60 a second each way, loops
that sleep 4 ms.

`--family ipv4|ipv6` on `run` and `baseline` selects the loopback address on both
legs of the shaper. The default is IPv4. An IPv6 run needs a working `::1`
route and a Fray host that can bind a dual-stack socket.

`--wait-ms N` (on `run`, `host` and `probe`; P0-wait in the baseline) makes every
end block in Fray's `EventWaiter::wait` for at most N ms in place of sleeping, so
a pass starts as soon as an event is ready. The report's `loop_mode` says which
(`sleep` or `wait`) and `loop_ms` gives the sleep or the timeout. In wait mode a
pass follows each arrival, so `age_us` is sampled mostly just after one and reads
lower than in sleep mode; compare delays between the two, not ages.

Loop pacing: every end of an in-process run starts at the same instant, and two
loops with the same sleep then stay in step, so a datagram would always wait
nearly a whole sleep for the other end's next pass. To keep the ends out of step
the host's sleeps are 2% short and each client's are 1% to 4% long (fixed for
the run, from the seed). Waits are not skewed. The remote mode, where the ends
are on different machines, sleeps exactly as asked. Sends are scheduled from deadlines, so the
rate does not drift with the sleep.

Rooms: the probe's host is dedicated and sets `NetConfig::max_room_players` to
255, and each room asks for exactly as many seats as it has clients, so one room
can hold up to 255 clients (`run --clients 64`). `--stats-every-ms N` (on `run`)
reads each link's statistics at most every N ms instead of after every send:
each read takes the room's peer lock, which matters in a large room.

`cargo test -p fray-netlab --locked` runs the shaper's own tests and the probe's
acceptance tests (about two minutes). The tests are timing tests and run one at a
time.

## Mixed traffic across machines

Build the same Fray revision on the host and all clients. Run one arm at a
time on the host.

```sh
cargo build --release --locked -p fray-netlab
NETLAB=./target/release/fray-netlab

"$NETLAB" wan-host --port 47800 --clients 16 --seconds 10 > control-host.json
"$NETLAB" wan-host --port 47800 --clients 16 --seconds 10 \
  --transfer-clients 4 --bulk-kib 96 > bulk-host.json
```

The host prints its temporary join token to stderr and waits up to 25 seconds
for all 16 seats. Share the token privately. Set `ADDR` on the client machines
to the home host's reachable `IP:47800`, with brackets around an IPv6 address.
Set `TOKEN` for the current arm. Run this in `sh` on each client machine and
assign disjoint slot ranges totalling 16. For the bulk arm set `arm=bulk` and
replace `set --` with `set -- --bulk-kib 96` to enable application receipts.

```sh
NETLAB=./target/release/fray-netlab
arm=control
set --
slot=1
last_slot=16
mkdir -p "$arm"
pids=
while [ "$slot" -le "$last_slot" ]; do
  "$NETLAB" wan-probe --addr "$ADDR" --token "$TOKEN" --seconds 10 "$@" \
    > "$arm/client-$slot.json" 2> "$arm/client-$slot.err" &
  pids="$pids $!"
  slot=$((slot + 1))
done
failed=0
for pid in $pids; do wait "$pid" || failed=1; done
test "$failed" -eq 0
```

Each seat exchanges 60 updates per second (1,000 bytes downstream, 100 bytes
upstream) over direct QUIC. Both ends use a 3,072-byte datagram queue. Two
seconds into the run, the shipped `BulkSender` starts sending 128 KiB in
ordered 1 KiB chunks to each of the first four clients to join, at 96 KiB/s
total for the room and with an 8 KiB per-recipient receipt window. If the seats
span networks, stagger arrivals to keep the recipient networks the same in
both repetitions and verify the assignments using the client keys in the
reports. The burst and per-recipient `--pace-kib` modes are also available.

The WAN reports include per-seat `link.samples` taken at least 250 ms apart
while gameplay is being submitted. Each sample records elapsed time on the
local run clock, cumulative gameplay submissions and decoded arrivals
(including stale arrivals), QUIC's smoothed RTT and packet counters, and
the current datagram queue size. Use `--clock-group` to relate each report
to that device's monotonic clock. Samples include warm-up. Use the fresh
arrival counts for the measurement window to check qualification. A pause
in the game loop can also delay a sample.

Match `snapshot_submissions` on each host seat to `snapshot_arrivals` on
the corresponding client by sequence number. Do the reverse for
`input_submissions` and `input_arrivals`. The traces include warm-up and
record only fresh arrivals. They are written after the run.

- Subtract the sender's `due_us` from its `tick_us` to see how late the
  loop ran. A late loop can skip deadlines. Only actual submissions have
  sequence numbers. Subtract the tick from `submit_us` for the remaining
  work before handing the update to Fray.
- Subtract the receiver's `read_us` from its `poll_us` for time waiting
  to be polled after Fray read the datagram from QUIC. A missing timestamp
  (for example, a read before the measurement clock started) is null.
- To bound the time from submission to read, take read minus submit.
  For snapshots subtract the upper and lower bounds of
  `freshness.clock_offset` (client time minus host time), respectively.
  For inputs add the lower and upper bounds. Without clock bounds, compare
  only times on the same device. The interval includes QUIC queues and
  transport task scheduling as well as time on the network.

### Field routes and competing upload

Run on equipment and networks you control. For the native IPv6 run, use a
globally routed IPv6 address on the home host and join from a separate native
IPv6 network. Allow the test UDP port through the host and router firewalls.
For IPv4, make the home host reachable on the test UDP port and put at least
one client on confirmed carrier-grade NAT. Obtain carrier confirmation or
check the carrier-facing address for [RFC 6598 shared space]. For a handset
with a carrier-assigned private IPv4 address, record the active mobile
interface and the different public IPv4 source seen by the host on an
explicitly cellular probe. Verify that traffic bypasses VPNs. Record the
carrier, address classes and which seats used the path. The QUIC report
verifies the UDP address family on both ends. Remove any temporary firewall
or forwarding rules after the tests.

#### Native IPv6 preflight

On each machine, set `PEER_V6` to the other machine's global IPv6 address.
Run the route check for that machine's OS. Verify the route uses the
internet-facing network interface and the machine has a global address
from its own provider.

```sh
# macOS
route -n get -inet6 "$PEER_V6"
# Linux
ip -6 route get "$PEER_V6"
```

Set `HOME_V6` on the off-site client to the home host's global address.
With the test UDP port allowed, use a two-seat run to check reachability
before starting the upload or running all 16 seats.

```sh
# On the home host
"$NETLAB" wan-host --port 47800 --clients 2 --seconds 5 > preflight-host.json
# On the off-site client, with TOKEN from the host for this run
for seat in 1 2; do
  "$NETLAB" wan-probe --addr "[$HOME_V6]:47800" --token "$TOKEN" \
    --seconds 5 > "preflight-client-$seat.json" &
done
wait
# On each machine, check its own report
jq -e '.joined_seats == 2 and all(.seats[];
       .link.udp_address_family == "ipv6" and .inputs_received > 0)' preflight-host.json
jq -se 'length == 2 and all(.[];
        .link.udp_address_family == "ipv6" and .snapshots_received_in_window > 0)' \
  preflight-client-1.json preflight-client-2.json
```

#### Room-code joins with a chosen STUN server

For an IPv4 hole-punching run, set `STUN` to the same reachable
`HOST:PORT` on both machines. Netlab uses that single server for UDP
address discovery and the stock Nostr relays for signalling. The room
code is printed as JSON on stderr after the host reaches a relay.
Automatic router mappings and LAN beacons are disabled in this mode.

```sh
"$NETLAB" wan-host --stun "$STUN" --clients 16 --seconds 10 > host.json
# Use ROOM_CODE from the host's stderr to launch each client.
"$NETLAB" wan-probe --room-code "$ROOM_CODE" --stun "$STUN" --seconds 10 > client.json
```

Use the same load, bulk, clock-group and checker options as for an
address-and-token run. Check the router for existing forwards before the
run, and record the actual gameplay path from the host and client reports.

For join diagnostics, add `--join-trace true` on both ends and capture
stderr. Select only lines beginning `fray_join ` for sharing. The host's
regular stderr also contains the temporary room code or token. Each trace
uses elapsed microseconds from its own process, so compare stage durations
within each process. The trace records candidate counts by type, punch
submissions, QUIC progress, seat admission and the first snapshot. A punch
submission counts a local socket send. QUIC contact confirms whether
eligible traffic also reached the other endpoint.

Start with `wan-host --clients 1 --seconds 5 --stun "$STUN" --join-trace true`
and one probe. Use a fresh room for each repeat. Compare `--port 0` with
a fixed unforwarded port under the same signalling, address observer and
network routes. Then repeat with `--clients 16` and the same launch
stagger for both port choices. Start with no bulk or competing upload.
Keep failed joins in the results. In a multi-seat run, the first snapshot
also includes the wait for the remaining seats to join.

If clients time out during a QUIC dial, compare the fixed-port runs with
and without a temporary UDP forward on a home router you control. Confirm
the host sees a public IPv4 source for each cellular probe. The
[giffgaff field test](wan-field-results.md#giffgaff-cgnat-with-a-forwarded-home-port)
records both conditions and the commands for the forwarded route.

#### Competing upload

Measure the idle uplink from the home network to a controlled off-site
receiver. Start a competing TCP upload on the same home uplink before each
arm and keep it running through the measurement. Set a constant rate close
to the measured capacity that leaves room for the roughly 8 Mbit/s snapshot
stream, bulk traffic and transport overhead. Record transferred bytes and
interval rates. Record when the load and the Fray arm start and finish on
the home machine so you can verify the load covered the measurement.
Use the same rate and path in both arms. For example, with [iperf3], allow
TCP 5201 from the home machine at the receiver. Replace `80M` with the rate
chosen for your uplink and set `FAMILY` to `-6` for native IPv6 or `-4` for
IPv4 on both machines.

```sh
# Start a one-shot receiver off-site for each measurement.
iperf3 "$FAMILY" -s -1 -p 5201
# Measure available home upload first.
iperf3 "$FAMILY" -c "$RECEIVER" -p 5201 -t 10 -J > upload-capacity.json
# Restart the one-shot receiver for each arm, then start the load from home.
iperf3 "$FAMILY" -c "$RECEIVER" -p 5201 -b 80M -t 45 -J > "$arm-upload.json"
```

Keep the machines, routes, workload and competing upload the same. Run at
least two pairs per route with opposite arm orders and retain failed attempts.
Collect each arm's 16 client reports in one JSON Lines file. Keep the mapping
from slot filenames to field route notes.

```sh
cat control/client-*.json > control-clients.jsonl
cat bulk/client-*.json > bulk-clients.jsonl
jq -ne --arg family ipv6 --argjson require_continuity true --argjson require_input_continuity true \
  --slurpfile control_host control-host.json --slurpfile control_clients control-clients.jsonl \
  --slurpfile bulk_host bulk-host.json --slurpfile bulk_clients bulk-clients.jsonl \
  -f .github/scripts/check-fray-wan.jq
```

Use `--arg family ipv4` for the IPv4 route. The checker pairs host seats and
client reports by ephemeral client key. For each seat in each direction it
requires delivery of at least 98% of the scheduled updates and 98% of the
updates handed to Fray. It counts usable updates by sender timestamp after
one second of warm-up, with a short receive drain. The checker requires each
transfer to finish in order during play and zero chunks at non-recipients.
Publish the commands, same-build revision, actual paths, upload measurements,
and verdicts. Omit join tokens and subscriber addresses.

Check continuity independently of the change in p99. A slow control can
make a poor treatment look good. The command above rejects a gap over
100 ms between fresh snapshots for any player in either arm (exit 2
when the relative test passes). The threshold is a test budget for this
60 Hz workload. The checker always reports the longest gap, the number
of affected seats, and per-route p99 bounds and gaps. It rejects a change
in the number of seats on each route. Older reports without route labels
appear as `unrecorded`. To reproduce a historical relative verdict, omit
`--argjson require_continuity true` and read the separate `continuity` field.
Use the second flag, `--argjson require_input_continuity true`, to apply
the same 100 ms budget to inputs at the host. Each seat's `input_continuity`
measures in-order advances on the host clock. Gaps start at the window
boundary or the previous fresh input and include silence through the end
of the window. Compare `gaps_over_100ms` with `trailing_gap_us` to tell
whether play resumed. Inputs arriving in the drain count towards delivery
if sent in the measurement window, but cannot shorten a stall during play.
The strict input check exits 2 for a gap or missing measurements in either
arm when freshness passes. Omit both flags to replay older reports. The
input verdict then reads `unrecorded` when any seat lacks measurements.

See the [mobile handover trial](handover.md) for the distinction between
recovery and continuous delivery. A gap measures time without new state. It does not establish where a packet
was delayed or whether the player saw a freeze.

Each client measures a fixed-length window after one second of warm-up.
The report provides lower and upper bounds for time-weighted p99 snapshot
age and time above 50 ms or 100 ms. They use the tightest complete datagram
echo to bound the client-minus-host clock offset, with an allowance of 200
ppm combined monotonic clock drift and 2 µs of timestamp rounding. The
client's transmit time and the host's receive time give the lower offset
bound. The host's reply time and the client's receive time give the upper
bound. This works with asymmetric paths. It can give a wide interval on
high-RTT links. A missing echo leaves freshness bounds unavailable.

For a transfer with a completion timestamp, subtract the host's
`transfer_start_host_us` from `transfer_complete_client_us`. Subtract the
upper clock offset from that difference for the lower completion-time
bound, and subtract the lower offset for the upper completion-time bound.
Check for 128 valid chunks per recipient, zero on non-recipients, and all
clients connected through the window. Take the largest lower bound and the
largest upper bound across clients to report the interval for the worst
player. Record client machines and routes as well as seat count when
comparing runs. The checker subtracts the control's worst-player lower bound
from the bulk arm's worst-player upper bound to find the greatest possible
increase from independently timed arms.

On Android, Linux and macOS, pass `--clock-group LABEL` to both arms on each
machine to compare them on the same monotonic clock. Assign one distinct label
per machine, such as `home` and `remote`, and reuse it across that pair only.
Keep all machines awake, on the same boot and on the same networks, with the
same number of seats per machine. Start the second arm within two minutes
of the first. The unknown clock offset cancels within each group. The checker
allows 200 ppm combined drift over the full pair and applies the resulting
bound across groups, even when different machines have the worst player in
each arm. It intersects this bound with the one from independent echoes.
Only an increase bounded above by 16,667 µs passes. If the interval straddles
the limit, the result is inconclusive and the checker exits nonzero.

[RFC 6598 shared space]: https://www.rfc-editor.org/rfc/rfc6598.html
[iperf3]: https://software.es.net/iperf/invoking.html

The [home internet field results](wan-field-results.md) record the measured
IPv4 CGNAT runs and the available IPv6 route. The
[room-code field results](room-code-field-results.md) record the stock
starter's join attempts on the same IPv4 paths and a direct UDP control.

### UDP relay fallback

Set up a node's UDP ingress and its outbound tunnel from the host as described
in [Operator-run UDP fallback](../../docs/transport-v6.md#operator-run-udp-fallback).
Keep router forwards and UPnP off on both player networks. Netlab disables UPnP
for these room-code runs. Set `RENDEZVOUS` to the selected Nostr WebSocket URL
and `INGRESS` to the node's public UDP address and ingress port.

```sh
"$NETLAB" wan-host --port 47800 --clients 1 --seconds 10 \
  --rendezvous-relay "$RENDEZVOUS" --relay-ingress "$INGRESS" --join-trace true

"$NETLAB" wan-probe --room-code "$CODE" --seconds 10 \
  --rendezvous-relay "$RENDEZVOUS" --join-trace true
```

Set `CODE` from the host's stderr. Pass `--stun "$STUN"` on both commands
to compare direct hole punching via an operator-selected Spry or other
observer. With only `--rendezvous-relay`, the probes skip STUN.

Run a no-ingress control on the same networks, then repeat with the ingress
and check the client JSON for `path: "Relayed"` and advancing snapshots.
The `first_snapshot_us` value includes the wait for all configured seats
to join. Add a client on the host's LAN and check that it reports `Lan`
while the remote client reports `Relayed` in the same room. For the 16-seat
bulk pair, keep seat routes and transfer recipients consistent between arms.
Compare delivery, the absolute p99 snapshot age by path and the change in
worst-seat p99 with bulk enabled.

#### Isolated two-NAT check

In a Linux network namespace test, the host and remote client each used a
separate IPv4 NAT with randomised UDP source ports and established-only
inbound forwarding. A dedicated namespace served Spry STUN and Nostr
signalling. The host opened WireGuard out to the UDP relay namespace.
The same-LAN client sat on the host side of the first NAT.

With STUN candidates present and no relay ingress advertised, the remote
probe received a room-code answer and failed at `Connecting`. With ingress,
three fresh two-seat rooms each admitted the remote seat over `Relayed`
and the local seat over `Lan`. Both seats received gameplay in every room.
The relayed seat's first snapshot arrived in 1.77 to 2.17 seconds.

The Stampede headless client and host, built against the same Fray changes,
also exercised this fixture. With ingress off, the remote game client
failed at `Connecting`. With ingress on, three fresh races had one LAN seat
and one relayed seat. The relayed client's first race snapshot arrived in
2.43, 2.92 and 2.63 seconds. It received 218 of 219, 213 of 215 and 217 of
219 expected race snapshots. Its p99 inter-snapshot gaps were 110, 141 and
144 ms respectively. These were eight-second game-client runs.

An earlier 16-seat pair on the same worker filled both rooms with eight
LAN and eight relayed seats each, and completed all four 128-chunk transfers
over relayed paths. Delivery fell below 98% on both paths in that pair.
The run coincided with software builds and used an observer that failed to
start.

Two repeat pairs on the M4's isolated ARM64 Linux worker passed
[`check-fray-wan.jq`](../../.github/scripts/check-fray-wan.jq). Spry produced
STUN candidates for the host and all clients. Each room ran for ten measured
seconds at 60 Hz, with eight LAN and eight relayed seats and no disconnects.
The bulk rooms used a 96 KiB/s shared budget. Four relayed seats each received
all 128 chunks in order. The fewest updates received by any seat were 595
snapshots and 595 inputs out of 600 scheduled in each direction.

| Arm order | Control worst-seat p99 snapshot age | Bulk worst-seat p99 snapshot age | Upper bound on p99 increase |
| --- | ---: | ---: | ---: |
| Control, then bulk | 43.62–48.46 ms | 15.82–20.67 ms | −22.95 ms |
| Bulk, then control | 16.15–21.02 ms | 18.19–23.03 ms | +6.88 ms |

The first control was slower than its bulk room. With the order reversed,
the upper bound was 6.88 ms against the 16.667 ms limit. The longest time
to the first snapshot across the four rooms was 4.19 seconds, including the
staggered admission of all 16 seats. These runs used the UDP-fallback changes
on base `18ac244`, with ARM64 Netlab binary SHA-256
`28170facd1bf6214943449dc95fc87e4966323c04be180872d478eadc15d0679`.

Four further five-second Stampede races checked route selection with the
operator relay available. All four probes received 129 snapshots. In two
relay-only rooms, the client started the first QUIC dial 1 and 2 ms after
processing the relay answer, with no hole-punch rounds. The two rooms with
both routes advertised exercised automatic fallback across the two NATs and
direct preference on the host's LAN.

| Candidates advertised | Client network | Path used | Time to first snapshot |
| --- | --- | --- | ---: |
| Relay only | Second NAT | Relayed | 1.687 s |
| Direct and relay | Second NAT | Relayed | 2.053 s |
| Direct and relay | Same LAN | LAN | 1.721 s |
| Relay only | Second NAT | Relayed | 1.686 s |

The Stampede headless binary was built on base `45f4cb9` with the local
Fray changes. Its ARM64 Linux SHA-256 was
`76bc8809af960d584e41dc6918a3848b83a00a20205c6b495a70cad84627c91d`.

#### Physical Android LAN check

A Pixel joined the M4 by room code on the home Wi-Fi. A private Nostr relay
carried signalling over a temporary USB TCP mapping. Gameplay used the
direct IPv4 LAN path. Netlab's first snapshot arrived in 1.17 seconds and
it received all 300 scheduled snapshots over five measured seconds.

The Stampede Android headless probe joined a separate fresh room the same
way. The first race snapshot arrived in 2.86 seconds. The probe received
218 snapshots in eight seconds, with no missing ticks between the first
and last. The p99 gap was 41 ms. The Android binary was built from the
headless changes on Stampede base `45f4cb9` against this Fray transport.
Its SHA-256 was
`8827bdfd05f52d7a164cba1ae2b19e2698ccee7534ce986dacf674ea118254a1`.

#### giffgaff direct-path control

The same Android build joined three fresh Stampede races from a Pixel whose
probe process was bound to giffgaff. The host ran on the home M4 with UPnP
disabled and no relay ingress. The owner-operated Spry observer returned
public IPv4 mappings. A test datagram from the Pixel did not reach the
fresh host socket before the race. As in the LAN check, room-code signalling
used the private Nostr relay over USB TCP. Gameplay used the cellular and
home internet connections.

| Race | Gameplay path | Time to first snapshot | Snapshots | p99 inter-snapshot gap |
| ---: | --- | ---: | ---: | ---: |
| 1 | Direct | 3.77 s | 209 | 54 ms |
| 2 | Direct | 3.25 s | 212 | 55 ms |
| 3 | Direct | 3.39 s | 210 | 50 ms |

Each run measured eight seconds of play with no missing ticks between the
first and last snapshots. This establishes a direct gameplay baseline for
this pair of connections.

Three more fresh races with join tracing used the same cellular, home and
USB signalling routes. All three took the direct gameplay path. Each
received 216 or 217 snapshots with no missing ticks between the first and
last, and p99 gaps of 48–53 ms.

| Race | Candidates ready to room-code answer | Hole punches | Winning QUIC dial to connection | Time to first snapshot |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 486 ms | 206 ms | 139 ms | 2.443 s |
| 2 | 457 ms | 204 ms | 207 ms | 2.315 s |
| 3 | 410 ms | 202 ms | 83 ms | 2.123 s |

The first interval starts once the client's candidates are ready. The
host's LAN candidate started first in each race. The public IPv4 candidate
was the only one to connect, 447–575 ms after the room-code answer including
the punches and stagger. The Android headless binary SHA-256 was
`a84fbccff43cc73e8b566feb6fca661117b2303485d959d77680c500411a844d`.

#### Internet signalling over giffgaff

Three fresh races used the same Android build, with Fray's three built-in
Nostr relays for WSS signalling and the owner-operated Spry observer on both
ends. The host kept UPnP off and advertised no UDP relay ingress. The Pixel's
process was bound to giffgaff for both signalling and gameplay. USB was used
to operate the handset, with no TCP bridge or reverse mapping.

| Race | Host WSS connections at ready | Candidates ready to room-code answer | Time to first snapshot | p99 inter-snapshot gap |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 of 3 | 705 ms | 2.386 s | 44 ms |
| 2 | 1 of 3 | 908 ms | 2.612 s | 46 ms |
| 3 | 2 of 3 | 896 ms | 2.663 s | 45 ms |

All three joined directly and received 217 snapshots over eight seconds,
with no missing ticks between the first and last. These races exercised
internet signalling and direct gameplay.

#### Public UDP relay field preflight

On 11 December 2026, an isolated Linux Stampede host on the home M4
attempted to open WireGuard out to a temporary operator-run VPS relay.
The host's container published no ports. The Pixel test process bound to
giffgaff and received a matching binding reply from the owner-operated
Spry observer, confirming a public mapping for its non-public IPv4 address.

The home container emitted three WireGuard handshake datagrams. None
appeared at the VPS public interface or the relay container. Separate UDP
probes from native macOS on the M4 and from the giffgaff-bound Pixel were
also absent at the VPS interface on both approved UDP ports. An inbound
SSH SYN from the M4 reached the same interface as a capture control.

The tunnel did not establish during this preflight. Both fixtures and
their temporary port bindings were removed.

#### Public UDP relay field runs over giffgaff

The repeat allowed WireGuard from the observed home IPv4 and game ingress
from the observed giffgaff IPv4 in the VPS cloud firewall. The home M4
container still published no ports and opened the tunnel outbound. All
eight home-to-VPS tunnel pings returned. The Android client used the
giffgaff-bound process, public Nostr WSS signalling and the owner-operated
Spry observer, with no USB network mapping. Both binaries matched the
SHA-256 values recorded above.

The two unfiltered runs advertised LAN, STUN and relay candidates and
chose the relay. For the remaining runs, a rule inside the game host
container dropped direct IPv4 UDP to the game port while allowing Spry
replies and the tunnel. With ingress absent, the direct-only control
received a room-code answer and failed at `Connecting` after trying both
direct candidates. No packet matched the scoped direct UDP ingress drop rule.

| Fresh room | Path | First snapshot | Snapshots | p99 gap | Median RTT |
| --- | --- | ---: | ---: | ---: | ---: |
| Unfiltered 1 | Relayed | 4.329 s | 212 | 46 ms | 236 ms |
| Unfiltered 2 | Relayed | 4.620 s | 215 | 48 ms | 126 ms |
| Relay only | Relayed | 2.806 s | 215 | 45 ms | 129 ms |
| Direct and relay 1 | Relayed | 3.584 s | 215 | 47 ms | 146 ms |
| Direct and relay 2 | Relayed | 3.931 s | 214 | 48 ms | 228 ms |
| Direct and relay 3 | Relayed | 3.942 s | 215 | 47 ms | 154 ms |

All six gameplay runs completed their eight-second window with no missing
ticks between the first and last snapshots. The relay-only answer started
one QUIC dial. Each mixed answer started three. The relay VPS forwarded datagrams
in both directions, and the fixture used no port forwarding on either
player router. The temporary cloud rules, host and relay fixtures, both
public bindings and the Android test files were removed afterwards.

#### ForgeSworn Node signalling preflight

An isolated Node gateway used the published `winter-grid/gateway.conf` and
`winter-grid/relay.toml` with the pinned Nginx 1.30.9 and nostr-rs-relay 0.8.12
images. The gateway served Node's NIP-11 information over TLS. Stampede used
loopback WebSockets to a bridge, which validated the fixture certificate on
all four upstream connections. The Pixel reached the bridge through USB,
while race traffic used direct IPv4 over giffgaff and the home connection.

| Client signalling route | Time to first snapshot | Snapshots | p99 inter-snapshot gap |
| --- | ---: | ---: | ---: |
| `/fray/relay` | 2.360 s | 217 | 49 ms |
| `/winter-grid/relay` | 2.209 s | 217 | 43 ms |

Both eight-second runs used the same Android build as the traced direct
control and had no missing ticks between the first and last snapshots.

## CI measurements

The [Fray checks workflow](../../.github/workflows/checks.yml) runs the library
tests and a native IPv6 shaper smoke test on Linux and macOS. Its Linux netlab
job uploads JSON reports for clean
loopback in both polling modes, two eight-client rooms on the Wi-Fi profile
over IPv4 and IPv6, and an isolated host with eight and sixteen clients.
Each artifact records the tested commit, toolchain and runner. The job checks
that all peers join and stay connected, and that every Wi-Fi link uses the
requested address family. Each direction must send at least 98% of the planned
60 updates per second per peer overall. Clean runs must deliver at least 99%
of sends, and shaped Wi-Fi runs at least 98%. The least-served peer must receive
at least the product of those two floors times its planned update count. This
keeps a room-wide average from hiding a peer that receives too few updates.
Use the latency, state age, jitter and resource measurements to spot changes.
Reproduce them on a controlled machine with the same commands before drawing
performance conclusions, and run the Netlab timing assertions there.

## Gameplay during a reliable transfer

```sh
cargo run -p fray-netlab --release -- mixed
cargo run -p fray-netlab --release -- mixed --down-kbit 1000 --pace-kib 32
cargo run -p fray-netlab --release -- mixed --down-kbit 1000 --pace-kib 48 --family ipv6 --seed 2
cargo run -p fray-netlab --release -- mixed --host-up-kbit 10000 --transfer-clients 4 --pace-kib 48
cargo run -p fray-netlab --release -- mixed --host-up-kbit 20000 --transfer-clients 4 --pace-kib 48
target/release/fray-netlab mixed --host-up-kbit 10000 --transfer-clients 4 --bulk-kib 96 > bulk-10.json
target/release/fray-netlab mixed --host-up-kbit 20000 --family ipv6 --transfer-clients 4 --bulk-kib 96 > bulk-20.json
target/release/fray-netlab mixed --host-up-kbit 20000 --step-down-kbit 10000 --transfer-clients 4 --bulk-kib 96 > bulk-step.json
```

`mixed` runs one room of 16 players at 60 Hz on the Wi-Fi profile for 12 seconds
per scenario. `--seconds` changes the duration. `--down-kbit` adds a downlink cap
to each client's path. At 1,000 kbit/s the cap leaves room for the 480 kbit/s of
gameplay payload but constrains a bulk transfer. The scenarios compare Fray's
default 256 KiB datagram queues with 3,072-byte queues. For each queue size the
control exchanges gameplay datagrams only. A second run sends a 128 KiB
reliable burst a quarter of the way through. The transfer uses 128 ordered
1 KiB chunks per recipient. `--transfer-clients N` starts simultaneous
transfers to the first `N` clients and defaults to one. `--pace-kib N` adds a
third run for each queue size with the same payload and start time, capped at
`N` KiB/s per recipient. The host submits one chunk per recipient on an eligible
pass, spacing submissions at least `ceil(1000000 / N)` microseconds apart.
A late pass can delay the transfer further. Recipients join in order to pair
their shaper flows across scenarios. Use the same seed for paired comparisons
and repeat across seeds.

`--bulk-kib N` adds the library's opt-in `BulkSender` at `N` KiB/s total
for the room. Netlab lets each recipient hold up to 8 KiB of unacknowledged
chunks and sends a reliable receipt after validating each chunk. With
`--step-down-kbit N`, both the control and treatment start at the specified
host uplink rate and fall to `N` kbit/s at the planned transfer start.
One second later the downstream path drops traffic for 150 ms while upstream
continues. The first recipient's game loop also defers bulk receipts by 250 ms.

In these runs, `mixed.blackout` records the probe clock just after disabling
and restoring the downstream path, with the shaper's loss count between
the switches. The `clients` array follows client index order. Each entry
pairs the last fresh snapshot polled in the measurement window before the
interruption with the first fresh snapshot generated at or after restoration
and polled by the end of gameplay. Missing observations are `null`. A queued
older tick or an arrival during drain cannot demonstrate recovery.

The checker reports the longest wait from restoration to that new snapshot
across all players, the first four seats and the other twelve. In the control,
the first four seats are the corresponding players without transfers. This
measures when current play can resume. Check the age and gap measurements
as well to see whether progress was sustained. The checker validates recovery
whenever either arm includes blackout data. Pass `--argjson require_recovery true`
to reject older reports without those observations.

Add `--adaptive-bulk true` to `mixed --bulk-kib N` to run a further
`small-adaptive` arm alongside the fixed budget and control. On `wan-host`
the flag enables feedback for that host. Keep the clients on `--bulk-kib N`.
The minimum, last and number of changes describe the rates at actual chunk
submissions. Allow enough time for the payload at a reduced rate. A partial
transfer still fails the check.

Every 250 ms the sender compares smoothed RTT to a slowly ageing minimum
and checks changes in lost packets and gameplay queue overflows. A rise
above both 12 ms and 25%, at least two losses and at least 2% loss in the
interval, or an overflow triggers a reduction. The payload floor is half the
configured rate for one affected path in a multiplayer room and a quarter
when multiple paths or a sole player are affected. Healthy samples restore
one eighth of the configured rate. Short stalls can still happen before
the next sample, and transfers already handed to QUIC stay in order.

Run the release probe on an otherwise idle machine. The following check
requires 16 connected players with freshness data, at least 98% of the
planned gameplay sends in each direction in both runs, and all 512 ordered
chunks delivered to the correct four peers. The worst player's time-weighted
p99 snapshot age with pacing must be no more than 16,667 µs above the
gameplay-only control with the same 3,072-byte datagram queue.

```sh
jq -e --argjson max_delta_us 16667 -f .github/scripts/check-fray-bulk.jq bulk-10.json
# For a report collected with --adaptive-bulk true
jq -e --argjson adaptive true --argjson max_delta_us 16667 -f .github/scripts/check-fray-bulk.jq adaptive.json
```

`--host-up-kbit N` caps the combined traffic leaving the host. Every player's
packets enter one FIFO before crossing their individual paths. You can apply
both caps in the same run. The host queue holds 65,536 bytes by default and
`--host-up-queue-bytes N` changes that limit. The rate and the
`shaper.host_uplink.admitted_ip_bytes` counter include the base IPv4 or IPv6
and UDP headers. They exclude link-layer overhead. The report also counts
packets dropped at this queue in `shaper.host_uplink.dropped_packets`.
Both host uplink flags also work with `run` and `shape`.

The JSON includes the regular probe report and a `mixed` section per scenario.
Each client reports the count of updates that advanced its state, the longest
gap between those updates, the p99 age of the latest state, and wall-clock time
spent with state older than 50 ms and 100 ms. The window runs from the planned
transfer start to the last scheduled gameplay send in every scenario. Gaps
are clipped to that window. State age grows between updates, and time with no
state counts towards both age thresholds. The p99 is weighted by time and is
`null` if the player had no state for more than 1% of the window.
The report counts planned, submitted, received, invalid and misdirected
reliable chunks. The legacy field `burst_sent_at_us` gives the first host
submission time for either transfer. The submission span covers the first to
last host pass that submitted chunks. The minimum gap records the smallest
interval between such passes. These measurements use the application clock.
`transfers` shows which clients received ordered chunks and when their
transfers completed. Client index 0 is `target` and indices 1 onward are in
`other_clients` in order. `reliable_completion_us` runs from the first
submission to the last valid chunk reaching the last receiving game loop.
It is `null` when any intended transfer is incomplete or invalid, or when
there is no transfer. Linux CI retains the per-client comparison, both
shared uplink comparisons and the room-budget runs on IPv4, IPv6 and the
interrupted IPv4 path. It checks that both arms send at least 98% of planned gameplay updates in
each direction, every player sees fresh updates, each
transfer reaches its recipient in order, and paced submissions meet their
configured spacing. CI records freshness and completion times without
applying the one-tick threshold to shared runners. The checker also reports
the longest gap and the most time any player spent with state over 100 ms
old in each arm. The deliberate 150 ms blackout is included in those figures.
Run `bash .github/scripts/test-fray-checks.sh` to replay the workload and
continuity regression checks.

### Measured room budget

The release probe on an Apple M1 Mac mini (macOS 14.6.1, Rust 1.94.1) used
16 players at 60 Hz, with 1,000-byte snapshots, 100-byte inputs and the
3,072-byte datagram queues. The budget was 96 KiB/s for the whole room with
four 128 KiB transfers. Gameplay and traffic shaping ran on the same machine.

| Shaped host uplink | Seed | Worst player p99 with gameplay only | Worst player p99 with bulk | Last transfer complete |
| --- | ---: | ---: | ---: | ---: |
| IPv4, 10 Mbit/s | 2 | 50.5 ms | 52.5 ms | 5.90 s |
| IPv6, 20 Mbit/s | 1 | 55.4 ms | 43.7 ms | 5.82 s |
| IPv4, 20 → 10 Mbit/s with downstream blackout and a slow recipient | 1 | 313.5 ms | 289.8 ms | 6.07 s |

All 512 ordered chunks arrived in each run above. The interrupted run
includes the blackout in its freshness window. During periods of high machine
load, a second interrupted run completed 473 chunks and a second IPv6 run
completed 284. Both fell below the gameplay send floor. A first IPv4
10 Mbit/s comparison had a scheduling stall in its control and delivered 94.8%
of the control snapshots. The figures above describe the measured shaped
workload. Real links and multiple rooms sharing one uplink need their own
qualification.

## Capacity

```sh
# N = 8, 16, 32, 64 and 128, 20 s each, once with loops that sleep 4 ms and
# once with both ends waiting (timeout 4 ms). One JSON object.
cargo run -p fray-netlab --release -- capacity
cargo run -p fray-netlab --release -- capacity --sizes 16,64 --modes wait --seconds 10
```

What one room of N clients costs its host. In one process the clients would
share Fray's two network threads with the host, so `capacity` runs the host in a
child process of the same binary (`capacity-host`, which only `capacity`
starts) and the N clients in its own process, on loopback with no shaper: each
client dials the host directly, all at once. The two processes agree on one
moment on the system clock and both count from it, so delays are still one way.
Traffic is as in `run` (1,000 bytes down, 100 up, 60 a second each way); link
statistics are read once a second, and age is not sampled (with many peers it
would be most of the loop's work). Each row reports:

- `joined`, `all_joined`, `join_ms` (first dial to the last client connected),
  the first few `join_failures` and `host_peers` (peers the host's loop saw);
- `down` and `up`, pooled over every client, as in `run` (`age_us` is empty);
- `host`: the child's processor time over the window as a share of one core
  (`cpu_share_of_one_core`; 1.0 is one core busy, and Fray's two network
  threads alone can reach 2.0), its peak resident memory (`peak_rss_kib`, over
  its whole life) and its thread count; `clients_process`, the same for this
  process, which ran every client;
- `error`, when the row could not run; the run goes on with the next row.

Processor time comes from `/proc/self/stat` and memory from `/proc/self/status`,
so they are Linux only (zero and `null` elsewhere). The child stops when its
standard input closes, after a hard deadline, and is killed and waited for by
the parent on every way out of a row.

## What the report means

One JSON line. For each direction (`down` is host to client, `up` the other way):

- `sent`, `delivered`, `delivered_share`, and `min_peer_delivered` (the fewest
  updates delivered to any one receiving game loop, or `null` with no receivers);
- `delay_us`: one way, from the moment the sender handed the datagram to Fray to
  the loop pass that handed it to the game. It includes the receiving loop's own
  wait. Reported as p50, p95, p99, max;
- `jitter_us`: delay variation between consecutive in-order arrivals;
- `age_us`: **the age of the newest state at each loop pass** (now minus the send
  time of the newest sequence number seen), sampled once per pass between the
  first arrival and the last send. This is the figure a player feels;
- `stale`: datagrams handed over after a newer one.

`host_links` and `client_links` hold Fray's own link statistics (`LinkStats`)
for each end, read at the end of the run, plus the largest reading of the lossy
send queue seen while it ran (`lossy_send_queue_bytes_peak`).
Each link's `udp_address_family` is `ipv4`, `ipv6` or `null` for a virtual
path. It comes from the live connection.

Also `rtt_us` (round trip by echo), the shaper's own counters for the measured
window (`forwarded`, `dropped_loss`, `dropped_queue`), and `disconnected`.

Each datagram carries its sequence number and send time, the newest sequence
number and send time seen from the other end, how long ago that was seen (so the
round trip does not include the other end's wait), and how many datagrams the
sender has seen in all (so a remote probe can work out the share the other end
received, with no shared clock).

The shaper counts UDP packets, and the probe counts game datagrams. They are not
one to one: handshake, acknowledgements and keep-alives are packets too. When a
test needs the packets that carried a datagram, it sets `large_len` on the
profile, and the shaper also counts packets of at least that size in its
`large_*` counters.

## The shaper

Per direction (`DirProfile`), in this order: `loss`; a rate cap
(`rate_bytes_per_s`, `queue_bytes`, drop-tail); `delay_ms` plus a uniform extra
of `0..=jitter_ms`, with order kept; a hold of `burst_hold_ms` once every
`burst_period_ms`, then release at once. Rate, order and burst state are kept for
each client and direction. A small seeded generator (splitmix64) drives loss and
jitter. Timing: one blocking reader thread for each socket and one scheduler
thread with a time-ordered heap and a condition variable. On a clean profile it
adds about 0.03 ms at the median (a test checks it stays under 0.3 ms).

### Named profiles

`capped` is the down direction at 256 kbit/s with a 4 KiB queue, 20 ms each way.
`lan`, `wifi`, `mobile_mild` and `mobile` come from the four path models in
Stampede's race-session jitter harness. They do not map one to one, so:

| Profile | Stampede's model | Here |
|---|---|---|
| `lan` | 1 +/- 1 ms | delay 0, extra 0 to 2 ms |
| `wifi` | 15 +/- 8 ms, 0.2% loss | delay 7, extra 0 to 16 ms, 0.2% loss |
| `mobile_mild` | 60 +/- 30 ms, 0.5% loss, hold 80 to 200 ms every 2 to 4 s | delay 30, extra 0 to 60 ms, 0.5% loss, hold 140 ms every 3,140 ms |
| `mobile` | 80 +/- 60 ms, 1% loss, hold 120 to 300 ms every 0.7 to 2 s | delay 20, extra 0 to 120 ms, 1% loss, hold 210 ms every 1,560 ms |

The mean delay is kept. Differences: the shaper's jitter is one-sided (base plus
an extra), Stampede's is plus or minus; burst gaps and holds are the midpoints of
Stampede's ranges, not random; and Stampede's "late" share (a few percent of
packets late by another 100 to 250 ms) is left out, because it reorders and the
shaper keeps order within a direction. Loss is applied to every packet, not only
to lossy datagrams, so handshake and reliable data see it as well (QUIC repairs
those).
