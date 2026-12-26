# Mobile handover and recovery

A session can survive a change of network and still leave the player without
fresh state for a second. Check continuity and authenticated recovery separately.

## Change the client interface and return

On Linux with Docker and Python 3, build and run from the repository root.

```sh
cargo build --locked --release -p fray-netlab
python3 -B crates/fray-netlab/return_route.py target/release/fray-netlab
python3 -B crates/fray-netlab/test_handover.py
```

The runner uses an internal Docker bridge. Two Linux macvlan interfaces
give the client different link and IPv4 addresses on that bridge. A helper
with NET_ADMIN changes only the disposable client's network namespace.
It removes the original IPv4 address, takes the unused interface down and
checks the selected interface and source after each change. The probes
have no capabilities. One client dials one fixed host address with one
short-lived token. The interface changes twice during 30 seconds of play.
No game rejoin, relay, destination change or UDP forwarder is involved.

A pass requires one matching authenticated seat throughout and at least ten
fresh inputs and ten fresh snapshots on **each** of the three legs. The
checker uses the client clock anchor and the measured client-minus-host
offset bounds. A tick and its receive poll must be wholly inside a leg,
with a recorded QUIC read between them. The two uncertain switch intervals
do not earn recovery credit. The checker reports the time from confirmed
route selection to the first such poll in each direction as an upper bound.
It also reports the longest gap between fresh polls including the switches
and both window edges, and delivery against the greater of scheduled and
submitted updates. A successful recovery can still miss the 100 ms gap or
98% delivery targets. Those are separate results. This single seat cannot
establish the full-room transfer or p99 age criteria.

## Repeat with a full room and four downloads

Use the same Linux binary and Docker setup, plus jq. Run both orders and
keep both exit codes. Each comparison takes two fresh ten-second rooms.

```sh
for first in control bulk; do
  code=0
  python3 -B crates/fray-netlab/room_return.py target/release/fray-netlab \
    --first "$first" > "return-$first-first.json" || code=$?
  echo "$first first, strict exit $code"
done
```

Fifteen clients use IPv4 loopback in the host container. The sixteenth
uses the bridge and switches interface twice as above. Each runs in its
own process with a fresh identity. Both arms use the same 60 Hz workload.
The bulk arm shares a fixed 96 KiB/s across four recipients. The moving
player must receive 128 valid chunks, including at least one on each leg.
The probe records each valid chunk's poll time in `chunk_arrivals_us`.
Chunks polled during a switch count towards completion only. This shows
application progress on each leg. It cannot identify the interface that
carried any individual reliable packet.

The runner checks recovery on the moving seat in each arm, then runs
`check-fray-wan.jq` on all 16 with both continuity switches enabled.
Exit 0 requires 98% delivery per player in both directions, complete
transfers, no fresh input or snapshot gap over 100 ms and an upper bound
of 16,667 µs on the increase in worst-seat p99 snapshot age. Exit 1
means the age increase failed or was inconclusive. Exit 2 means a gap
exceeded the limit with the age check passing. Exit 5 covers delivery,
transfer, recovery and measurement errors. Setup errors can leave no
report. Keep the error alongside the other comparison.

On shared CI runners, missing reports, recovery, delivery or workload
failures fail the job. A timing miss (1 or 2) raises a warning and retains
the strict verdict in the report. A green job alone cannot certify timing.
The reports contain seat numbers and summary measurements. Keep field
evidence separate from this shared-kernel experiment.

## Repeat on a phone

Use matching probes, a test identity and one host IP and port verified
reachable independently over both mobile data and Wi-Fi. Keep VPN and
LAN restrictions in force. Run a single 30-second `wan-host --clients 1`
and `wan-probe --addr` pair with the normal token, no competing transfer
and `--clock-group phone` on the client. Keep the token and raw reports
private. Start on mobile data. Once gameplay is running, switch to Wi-Fi
and then back, leaving several seconds of play on each network.

Record the last observation of the old route and the first confirmation
of the new route on the **client** in microseconds on CLOCK_MONOTONIC
(Android or Linux), the same boot and clock as the client's anchor.
Use the actual network state, not the time a button was tapped. Store
the two pairs in a separate JSON file. Example values are illustrative.

```json
{"group":"phone","out":[38000000,38300000],"back":[48000000,48400000]}
```

```sh
python3 -B crates/fray-netlab/handover.py host.json client.json marks.json
```

The offline check relies on independently observed route changes and
the operator keeping the destination fixed. The reports alone cannot
establish either. Keep incomplete and disconnected trials with the results.
A local bridge does not reproduce cellular NAT or a phone changing radios.

## Loopback forwarder regressions

```sh
cargo test --locked -p fray-netlab --test mixed authenticated_room_recovers_after_
```

Each test joins one real QUIC client to a token-protected host through a
loopback UDP forwarder. The forwarder discards both directions for 250 ms
before each of two source changes, returning on a fresh mapping. The cases cover a new IPv4 port,
IPv4 to IPv6 and IPv6 to IPv4. The forwarder never terminates QUIC. Each
case requires replies, fresh inputs and fresh snapshots on all three
legs, and a single seat with the original identity.

The host keeps the original reply source when it matches the peer's current
address family, counting mapped IPv4 as IPv4. Otherwise the same bound
socket lets the operating system select a source for the new family.
A separate socket bound to the LAN around a VPN still discards non-local
traffic in both directions, including during migration. The client still
sees a stable destination. These checks leave phone route selection,
multi-homed routing and residential IPv6 untested.

## Residential IPv4 and mobile data, 13 December 2026

A one-seat Android probe used Wi-Fi and a mobile connection with a private
IPv4 address behind carrier NAT. The home host used one short-lived UDP
mapping. The test had no competing transfer. There was no global IPv6
address on the home test path.

| Attempt | Observed result |
| --- | --- |
| Join the home public address over local Wi-Fi | No inbound packets observed. Switching to mobile data during setup did not complete the join. |
| Join over mobile data, then switch to Wi-Fi | First snapshot in 372.477 ms. The public address remained unreachable from inside the LAN and the session timed out. |
| Wi-Fi to mobile data to Wi-Fi, with assisted routing | One authenticated seat persisted. The three paths carried traffic in both directions. First snapshot in 88.466 ms. |

In the assisted run a temporary on-device UDP forwarder switched its
upstream socket between the LAN address and the public mapping when the
default network changed. A host-side forwarder used a separate socket per
observed source. Both passed encrypted packets unchanged. There was no
debug bridge traffic tunnel or application rejoin. The trial required
explicit path changes and does not establish automatic handover in a game.

Over 24 seconds at 60 Hz, the client received 1,370 of 1,440 snapshots and
the host received 1,405 of 1,439 submitted inputs. The longest interval
between fresh snapshots was 1,040,214 µs. Both delivery directions missed
98% and the snapshot gap exceeded 100 ms. Host input gap measurements
were added afterwards. The temporary mapping was removed and the original
phone network settings verified.

These are diagnostic results from a development host and a previously
built client. The source revisions were not verified as a matching pair.
The SHA-256 digests identify the binaries used in the assisted trial.

| Binary | SHA-256 |
| --- | --- |
| Host | `73854769b70a383131183d16b2b0229b01ecd9598a5ae70ca96e939f2bfda24a` |
| Android | `269555de03502873c64af8ecdfeef543645ed5947e8207da60e75004d5071c5b` |

Repeat with matching builds, native IPv6 on both networks, and an
unassisted client before claiming mobile qualification.
