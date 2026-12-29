# Fray room-code join on home broadband and cellular

On 9 December 2026, the stock Fray starter completed **0 of 13 fresh room-code
joins** from giffgaff LTE across two home Macs on the same connection. All
trials reached `finding_host` and reported `Code not found (check the code, or
the host may have started).` No room-code trial received a gameplay update.
An address-and-token control to the first Mac joined over IPv4 UDP and
received its first gameplay update after 766 ms.

## Setup

The macOS hosts used Virgin Media residential broadband and a Hub 4 with public
IPv4. The client was a Pixel 10 Pro XL running Android 17, on the giffgaff LTE
internet interface `rmnet16` with a carrier-assigned private IPv4 address. The
client process bound to that Android network with `android_setprocnetwork`
before it opened sockets. Wi-Fi stayed enabled. This is the IPv4 CGNAT
topology used for the [Netlab bulk scheduler field runs](wan-field-results.md).

The starter binaries were release builds of `0eb7152fcb9bde41ab523301af1857b3bd32e8a5`.
For Android, follow the [NDK and cellular binding commands](wan-field-results.md#commands)
with `fray-starter` as the package and executable. The hosts used the default
relay, STUN and automatic UPnP settings. Each trial started a new host and
client process with fresh ephemeral identities. Start the client after the
host prints its room code. This run queried the router's UPnP table between
those two steps and checked it again after the host exited.

```sh
# Build the host.
cargo build --locked --release -p fray-starter

# Home host. Start this again for each trial.
./target/release/fray-starter host --code --dedicated --until-empty --max-players 2 --seconds 43

# On Android, from the directory containing the binary, with cellular routing.
./fray-starter join --code --room-code "$CODE" --seconds 30 --report-json
```

`--report-json` gives `last_join_stage`, `join_ms`, `first_state_ms` and the
number of gameplay snapshots. On failure, record the reason printed to stderr
as well. Keep invite codes and subscriber addresses out of the report.

## Stock client results

| Host | Trial | Time to failure | Automatic UDP mapping observed |
| --- | ---: | ---: | :---: |
| First Mac | 1 | 10,882 ms | No |
| First Mac | 2 | 11,746 ms | Yes |
| First Mac | 3 | 10,746 ms | Yes |
| First Mac | 4 | 10,741 ms | Yes |
| First Mac | 5 | 10,977 ms | Yes |
| First Mac | 6 | 10,795 ms | Yes |
| First Mac | 7 | 10,785 ms | Yes |
| First Mac | 8 | 10,750 ms | Yes |
| First Mac | 9 | 10,816 ms | Yes |
| First Mac | 10 | 10,799 ms | Yes |
| Second Mac | 1 | 10,704 ms | Yes |
| Second Mac | 2 | 10,714 ms | Yes |
| Second Mac | 3 | 10,848 ms | Yes |

Median time to failure was 10,797 ms on the first Mac and 10,714 ms on the
second. The router had no remaining test mappings after the runs.

## Relay and UDP controls

A separate repetition enabled Fray logging while keeping the same relay and
transport settings. The host received a TLS `CloseNotify` from `relay.damus.io`
and timed out dialing `nos.lol` and `relay.primal.net`. The handset connected
to `nos.lol` and `relay.damus.io`. Damus rejected nine event submissions from
the handset. The repeated room-code lookup ended in the same `finding_host`
failure. A WebSocket upgrade probe from the first Mac also failed for all
three relays.

On the second Mac, both the separate WebSocket probe and Fray connected to
`relay.damus.io`. Fray timed out dialing the other two relays. The handset
connected to `nos.lol` and `relay.damus.io` during the logging run. Damus
rejected nine event submissions from the handset. The room-code attempt still
ended in `finding_host`. The logs did not record the reason for the rejections.

The address-and-token control used that diagnostic host's automatically mapped
public address and its LAN token. With the Pixel still on cellular, the QUIC
join completed in 572 ms, the first snapshot arrived at 766 ms, and the client
received 126 snapshots in the seven-second run. The router had no remaining
test mapping after the host closed.

```sh
./fray-starter join --addr "$PUBLIC_IPV4:$MAPPED_UDP_PORT" --token "$LAN_TOKEN" \
  --seconds 7 --report-json
```

The first observed failure was relay rendezvous. The direct control establishes
UDP reachability to the first Mac when a caller already has the host address
and token. Native residential IPv6 still needs its own field run.

## Starter with an explicit relay

The revised starter was tested on the first Mac and the same cellular handset.
With the public defaults, one repeat again failed at `finding_host`. The host
printed `Room-code relay connections: 0/3` and the client reported that no host
answered.

Three fresh rooms then used `--code-relay` on both peers. The relay was a
temporary localhost WebSocket fixture that acknowledged and forwarded Fray's
offer and answer events. The handset reached the fixture through USB `adb reverse`
and a private SSH forward. Gameplay used direct IPv4 UDP between the giffgaff
LTE process and the home Mac's automatically mapped UDP socket.

| Trial | Join | First gameplay snapshot | Snapshots in a seven-second session |
| ---: | ---: | ---: | ---: |
| 1 | 2,234 ms | 2,314 ms | 94 |
| 2 | 1,608 ms | 1,758 ms | 105 |
| 3 | 1,645 ms | 1,750 ms | 105 |

In each run the fixture logged one accepted and delivered kind `20910` offer
and one accepted and delivered kind `20911` answer. The host independently
reported admitting the test player. These runs used private rendezvous and
the real LTE gameplay path. The [public WSS trials](#room-code-joins-over-public-wss)
below exercised discovery over the internet.

To repeat with a relay that accepts both event kinds, set `HOST_RELAY` and
`PHONE_RELAY` to URLs for the same relay. For a relay both devices can reach
over the internet, both variables can hold the same `wss://` URL. Run a fresh
host and use its printed code for each trial.

```sh
./target/release/fray-starter host --code --code-relay "$HOST_RELAY" \
  --dedicated --until-empty --max-players 2 --seconds 25

# Run on Android with cellular routing.
./fray-starter join --code --code-relay "$PHONE_RELAY" --room-code "$CODE" \
  --seconds 7 --report-json
```

## First Internet relay preflight

A separate attempt on 9 December 2026 used release builds of
`f96d0bf5116574de20d2a8bd23c5e2d72ad8ebf1`. The intended paths were a shared
public `wss://` relay for room discovery and direct IPv4 UDP between the
Virgin Media host and the giffgaff handset for gameplay. Set both relay
variables in the commands above to the same URL. Before starting the three
fresh rooms, verify that the relay answers a WebSocket subscription from the
test network and that the home host can reach its router for automatic UDP
mapping.

One [Cloudflare Quick Tunnel](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)
connected the test driver over public WSS to a loopback relay fixture. The
fixture answered a subscription. The test driver's Mac routed through a
tunnel and its UPnP router discovery failed. The second home Mac could query
the router and confirmed its public IPv4 address. Subsequent public WSS
preflights failed before a room was started. A Cloudflare preflight timed out,
and a later allocation returned HTTP 429. A temporary localhost.run endpoint
also failed the WSS preflight.

Zero Fray room-code trials started in this Internet relay attempt. Wi-Fi
stayed enabled on the handset, and Android reported a private IPv4 address on
its validated giffgaff interface. The router listed zero Fray port mappings
after the attempt.

## Room-code joins over public WSS

On 9 December 2026, three fresh rooms joined on the same release revision,
`f96d0bf5116574de20d2a8bd23c5e2d72ad8ebf1`. The M4 Mac hosted the rooms on
Virgin Media broadband. The Pixel's Fray process bound to the giffgaff LTE
interface `rmnet16` before opening sockets. Wi-Fi stayed enabled. USB staged
the binaries, launched the handset test and collected the reports.

Both peers used the same public `wss://` URL on a temporary
[LocalTunnel](https://github.com/localtunnel/localtunnel) endpoint. LocalTunnel
terminated TLS at its public edge and forwarded WebSocket traffic to a
loopback fixture on the test driver. The fixture served a random path and
handled Nostr subscriptions, end-of-stored-events replies, and accepted
offer and answer events. It forwarded events to subscribers matching the
kind and room or recipient tag.

In each run the fixture accepted and forwarded one kind `20910` offer and
one kind `20911` answer. The answer's proxy-reported public IPv4 matched the
home router's WAN address. The cellular offer arrived from a distinct
public address. The host admitted the test player and Fray reported direct
IPv4 UDP gameplay. The router had one automatic UDP mapping per run, with
each mapping removed at teardown.

| Trial | Join | First gameplay snapshot | Snapshots with `--seconds 7` |
| ---: | ---: | ---: | ---: |
| 1 | 2,808 ms | 2,917 ms | 82 |
| 2 | 3,170 ms | 3,242 ms | 75 |
| 3 | 3,789 ms | 3,861 ms | 63 |

To repeat, point `HOST_RELAY` and `PHONE_RELAY` in the explicit-relay commands
above at the same Internet-accessible `wss://` URL. For the fixture setup,
LocalTunnel `2.0.2` ran with `--local-host 127.0.0.1 --port "$RELAY_PORT"`.
Start a fresh host with `--seconds 35` for each trial and wait for the host's
`Room-code relay connections: 1/1` before launching the cellular client.

This run covers an explicitly selected Internet relay. The stock relay
attempts are recorded above, and the [scheduler field results](wan-field-results.md)
cover the separate bulk-transfer workload.

## Stock relay retest

On 10 December 2026, all three fresh rooms joined with the stock Starter
relay list. The macOS and Android release builds used
`7b8abeed439a88c6332610de7e9ac307269429a3`. The home Mac hosted on Virgin
Media broadband with public IPv4. The Pixel joined over giffgaff LTE,
using the same [process binding](wan-field-results.md#commands) to keep
traffic on the carrier network while Wi-Fi stayed enabled.

Use the [stock commands above](#setup) with `--seconds 41` on the host
and `--seconds 19` on the client. Both peers used the built-in relay list.
Each trial started fresh processes and ephemeral identities.

| Trial | Host relay counts observed | Join | First gameplay snapshot | Snapshots with `--seconds 19` |
| ---: | :--- | ---: | ---: | ---: |
| 1 | 1/3, then 2/3 | 1,942 ms | 1,994 ms | 340 |
| 2 | 2/3 | 1,529 ms | 1,592 ms | 349 |
| 3 | 1/3, then 2/3 | 2,110 ms | 2,169 ms | 337 |

The host admitted one player in each trial and the handset reported direct
IPv4 UDP gameplay. Each automatic UDP mapping was observed during the
trial and verified removed afterwards. A separate WebSocket upgrade probe
from the home Mac received HTTP 101 from `relay.damus.io` and
`relay.primal.net`. The TCP connection to `nos.lol` timed out in that probe.

## Owner-run Spry as the sole STUN endpoint

On 10 December 2026, three fresh Starter rooms used the same home Mac
and LTE-bound Pixel. Both peers kept the stock Nostr signalling list,
with one owner-run Spry UDP endpoint as their sole address observer.
A STUN Binding preflight received a reply from Spry. Automatic UPnP
and LAN beacons were disabled, and the router reported zero UDP mappings
before and after the trials.

| Trial | Host relays at start | Join | First snapshot | Snapshots | Gameplay path |
| ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 1/3 | 1,934 ms | 2,043 ms | 240 | Direct IPv4 QUIC |
| 2 | 1/3 | 1,611 ms | 1,683 ms | 247 | Direct IPv4 QUIC |
| 3 | 2/3 | 1,905 ms | 2,023 ms | 240 | Direct IPv4 QUIC |

For the Starter reproduction, build revision `5305ff4` with this
temporary configuration in `setup` on both peers, after choosing the
discovery mode.

```rust
config.stun = vec![std::env::var("FRAY_FIELD_STUN").expect("set the STUN endpoint")];
config.vpn_active = true;
config.lan_beacon = false;
```

Set `FRAY_FIELD_STUN` to the same owner-run UDP `HOST:PORT` on both peers.
Use the stock room-code commands with `--seconds 38 --dedicated
--max-players 2 --until-empty` on the host and `--seconds 14 --report-json`
on the LTE-bound client. Wait for at least one relay connection before
starting each client. Start fresh processes and ephemeral identities for
all three runs.

## Direct TCP and UDP between two NATed peers

On 10 December 2026, the peers were a Mac behind a Virgin Media home
router with public WAN IPv4 and a Pixel behind giffgaff LTE carrier NAT.
The Pixel was bound to LTE per process while Wi-Fi stayed enabled. This
used two separate access networks. Both peers reused the same observed
public socket across the two destinations sampled for each transport.
That observation covers those destinations and the lifetime of the test.

### Forwarded control

At Fray revision `5305ff46650528dacc6f6185ac45caf789fe66de`, build the
Starter for the two endpoints and run the host without `--code`. Forward a
temporary UDP port on the home router to the printed LAN port and give the
client the home WAN address, forwarded port and printed token.

```bash
cargo build --locked --release -p fray-starter
./target/release/fray-starter host --seconds 60 --dedicated --max-players 2
./fray-starter join --addr "$HOME_WAN:$FORWARDED_UDP_PORT" --token "$TOKEN" \
  --seconds 7 --report-json
```

Three joins used direct IPv4 UDP and received 124, 126 and 131 snapshots.
First snapshots arrived at 843, 584 and 473 ms. A separate temporary TCP
forward to a challenge listener delivered three 32-byte
round trips. The TCP listener saw globally routable IPv4 sources while
the handset's TCP sockets used carrier-private IPv4. Both controls ran
without Nostr discovery, STUN or a traffic relay. Both forwards were
removed and checked against the router's mapping table.

### Fray hole punching with no forward

For the room-code runs, the Starter host used the same source revision.
Apply these two settings locally in `run_host`.

```rust
config.vpn_active = true;  // Suppress automatic UPnP during the trial.
config.lan_beacon = false;
```

The router had no UDP forward to any tested host socket. A join using the
address and token failed at `Connecting` after 5.0 s on the unforwarded port.
Use the [stock room-code commands](#setup) with the settings above on the
host, and run fresh rooms for each repeat. The host used `--seconds 42
--dedicated --max-players 2 --until-empty`. The stock client used
`--seconds 12 --report-json`.

| Trial | Join | First gameplay snapshot | Snapshots | Gameplay path |
| ---: | ---: | ---: | ---: | :--- |
| 1 | 1,674 ms | 1,836 ms | 204 | IPv4 UDP |
| 2 | 1,891 ms | 1,967 ms | 200 | IPv4 UDP |
| 3 | 1,603 ms | 1,740 ms | 206 | IPv4 UDP |

Each host reached one of the three stock Nostr relays for room discovery.
STUN supplied public address candidates. Gameplay went directly between
the endpoints in every successful trial.

### Manually exchanged TCP endpoints

Each peer connected from one fixed local TCP port to two controlled
Internet hosts and compared its public IP and port as observed by those
hosts. In each trial both peers used the same local ports to dial one
another's observed public endpoints at a shared wall-clock time. Each
peer sent and verified the same random 32-byte challenge on the
resulting TCP connection.

Both peers verified the exchange in three of three trials while the
address-observation sockets were open, and in three of three further
trials after those sockets were closed and their closure was verified.
There was no TCP port forward. This exercised TCP simultaneous open
between the endpoints using addresses learned before the direct attempt.
The TCP probe ran separately from Fray, which uses QUIC for gameplay.

### Manually exchanged UDP endpoints

Each peer used one fixed local UDP port to send IPv4 STUN Binding
requests to `stun.l.google.com:19302` and `stun.cloudflare.com:3478`.
Both responses had to agree on that peer's public IP and port. Close the
STUN sockets, exchange the learned addresses out of band and reopen the
same local ports. Each peer sends a shared random 32-byte challenge only
to the other peer's learned address. Check that it receives that
challenge from the expected source IP and port.

Both endpoints verified the exchange in two of three trials, without
forwards or a discovery service contacted during the exchange. Neither
received the challenge in the second trial. The cause of that miss is
unconfirmed. This probe exercised raw UDP and did not run a Fray room.

These results cover one home router and one carrier NAT that showed stable
mappings across the sampled destinations. A pair of destination-dependent
NATs and a cold start without prior endpoint discovery remain untested.
