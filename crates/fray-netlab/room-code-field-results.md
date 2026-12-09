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
the real LTE gameplay path. Public-relay room-code joins on this connection
remain unverified.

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
