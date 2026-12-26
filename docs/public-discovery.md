# Fray public room discovery v1 draft

Fray games may list joinable rooms on shared Nostr relays. The same relay can
serve several games and several rooms run by one host identity. Discovery
uses signed, ephemeral [NIP-01] events. Fray negotiates a direct UDP path and
runs authenticated QUIC after discovery. Both sides need relays in common
and a reachable gameplay path. Each game decides whom it admits and how its
own gameplay protocol works.

## Try discovery on a ForgeSworn Node

Enable the relay with `./bin/forgesworn-node setup --fray-relay`, or set
`FRAY_RELAY=true` in the node's `.env` and run `./bin/forgesworn-node up`.
On NixOS set `services.forgesworn-node.frayRelay = true`. Use the node's
public HTTPS hostname in the WebSocket URL below. Use a node build whose
relay allows kinds `24787`, `20910` and `20911`.

From the Fray checkout, start the host in one terminal and the client in another.

```sh
cargo run --locked -p fray-starter -- host --name "Public practice" --public-relay wss://node.example.org/fray/relay
cargo run --locked -p fray-starter -- join --name "Player" --public-relay wss://node.example.org/fray/relay
```

The host prints `Discoverable room` and the public room key. The client prints
`Found public room`, then `connected to "Public practice"`, followed by
game state. Add `--data-dir` with a directory dedicated to the public host if
the starter should keep its identity across restarts.

### Record a field test

Add `--report-json` and a positive `--seconds` to the join command. The
client writes one JSON object to stdout and sends progress to stderr.

```sh
cargo run --locked -p fray-starter -- join \
  --public-relay wss://node.example.org/fray/relay \
  --find-seconds 30 --seconds 30 --report-json > match.json
```

The JSON contains timings and counters. It omits names, relay URLs, addresses,
keys, tokens and free-text errors. Keep the same build and run length when
comparing connections. Record the revision, network type and host region
alongside each report.

| Field | Meaning |
| --- | --- |
| `status` | `completed` when the client reaches the deadline, has submitted positions and has received game state. Other outcomes exit non-zero and still write the report. |
| `discovery_ms`, `join_ms`, `welcome_ms`, `first_state_ms` | Time spent looking for a listing, followed by times from selecting it to a connected transport, the game's welcome and the first accepted state. Unreached milestones are `null`. |
| `requested_seconds`, `elapsed_ms` | The client loop's time limit and actual elapsed time, including connection setup after discovery. |
| `link.gameplay_path`, `rtt_us` | The last gameplay path (`ipv4_udp`, `ipv6_udp` or `virtual`) and p50, p95, p99 and maximum of the smoothed QUIC RTT sampled about every 250 ms. The count of samples is included. |
| `link` | The last link counters for QUIC packets and Fray datagrams, plus the largest sampled lossy send queue. The whole object is `null` if the client saw no link. |
| `states_received`, `state_ticks_skipped` | Accepted newer states and tick gaps between the first and last accepted states. A late or discarded update can produce a gap. |
| `max_state_gap_ms`, `time_since_last_state_ms` | The longest gap between accepted states and the time from the last state to the end of the test. These are measured by the client's poll loop. |
| `worst_state_gap` | The two tick numbers, the number of skipped ticks and the longest client poll interval during that gap. This is `null` until two states arrive. |
| `worst_state_gap.client_receive_timing` | `gap_us` is the elapsed time between Fray reading those two states from QUIC. `from_receive_to_accept_us` and `to_receive_to_accept_us` are the time from each read to acceptance by the game. The object is `null` if either read lacks a timestamp. |

The report uses `schema_version: 1`. Failure statuses are `setup_failed`
for an error before lookup or connection, `discovery_failed` when lookup
fails, `join_failed` when the attempt returns an error, `join_timed_out`
when the client deadline expires before connection, `no_gameplay` when it
expires without both a submitted position and an accepted state, and
`disconnected` when the session ends early. Use stderr and `last_join_stage`
for details. The option also works with LAN, direct address and room-code
joins.

### Locate a stall in state updates

Start a fresh host for a single client and add `--state-trace host-states.json`.
Use a time limit or `--until-empty` so the host writes its trace when it exits.

```sh
cargo run --locked -p fray-starter -- host --dedicated \
  --public-relay wss://node.example.org/fray/relay \
  --seconds 120 --until-empty --state-trace host-states.json
```

Use the [JSON match command](#record-a-field-test) for the client. Keep both
files from the same room and run. The host trace records the first 12,000
snapshots, about ten minutes at the starter's 20 Hz rate. Each entry in
`states` is `[tick, elapsed_us]` with the host's elapsed time at handoff to
Fray. `samples_omitted` counts later entries. Each `max_input_wait_us` entry
gives the longest wait between Fray reading a datagram from QUIC and the
host polling it since the preceding snapshot, across all peers including
discarded inputs. It is null if no timed datagram was polled.
Each `send_progress` entry
describes the same tick as the entry at that index in `states`. It samples
sender counters immediately before the snapshot is handed off. `peer` is a
room-local connection number. The entry is `null` unless exactly one remote
player has a link to sample. Choose a fresh output path for each run.

Compare the total span and the longest interval between sends on the host
with the reported client gap. Each duration uses its own local clock.

```sh
jq -e --slurpfile match match.json '
  ($match[0].worst_state_gap // error("no complete client state gap")) as $gap |
  .states as $states |
  ($states | map(.[0]) | index($gap.from_tick) // error("first tick missing")) as $first |
  ($states | map(.[0]) | index($gap.to_tick) // error("last tick missing")) as $last |
  ((.send_progress // [])[$first:$last + 1]) as $progress |
  $progress[0] as $before | $progress[-1] as $after |
  if $last <= $first then error("ticks out of order") else
  {
    host_span_ms: (($states[$last][1] - $states[$first][1]) / 1000),
    max_host_tick_gap_ms: ([range($first + 1; $last + 1) |
      ($states[.][1] - $states[. - 1][1])] | max / 1000),
    client_gap_ms: $match[0].max_state_gap_ms,
    max_client_poll_gap_ms: $gap.max_client_poll_gap_ms,
    client_receive_timing: $gap.client_receive_timing,
    host_send_progress: (
      if ($progress | length) == ($last - $first + 1) and
         all($progress[]; . != null and .peer == $before.peer)
      then {
        snapshots_handed_off: ($last - $first),
        quic_datagram_frames: ($after.quic_datagram_frames - $before.quic_datagram_frames),
        peak_sampled_queue_bytes: ($progress | map(.lossy_send_queue_bytes) | max),
        overflows: ($after.lossy_send_overflows - $before.lossy_send_overflows),
        refused: ($after.lossy_send_refused - $before.lossy_send_refused)
      }
      else null end
    ),
    skipped_ticks: $gap.skipped_ticks
  }
  end
' host-states.json
```

A long interval between adjacent host ticks points to host scheduling. Compare
the host span with `client_receive_timing.gap_us` to see whether the gap
was already present when Fray read the datagrams from QUIC. This measurement
includes any time spent in the sender, the network and the receiver up to
that read. The two receive-to-accept times show how much time each state
then spent in the client's event queue and poll, including decoding.

In `host_send_progress`, compare snapshots handed off with datagram frames
encoded by QUIC between the two samples. A shortfall alongside a growing
queue or an increase in overflows or refusals points to sender pressure.
Frame counts confirm progress through QUIC packet construction. Packet
departure and arrival for individual ticks require separate timestamps. Queue
samples can miss a stall that starts and clears between two ticks.
`host_send_progress` is `null` for older traces or when the interval lacks
continuous samples for one connection.

Games can collect the same local receive timestamps with
[`ClientHandle::enable_lossy_receive_timing`](../crates/decented-net/src/client.rs)
and `poll_with_receive_time`. The timestamps are local monotonic clock
readings. A game can associate them with its own sequence numbers.

## Add discovery to a game

Use `fray_net::discovery` with the Fray transport already used by the game.
Give the game a stable ID under your own namespace and use the existing
Fray app tag. Choose one game compatibility number for builds that can play
together. Increase it when an older build would misread gameplay messages.
Fray adds its own transport version and the discovery format version to the
topic automatically. Leave LAN beacons enabled if the game also offers LAN
play, or set `NetConfig::lan_beacon = false` for a public-only lobby.

1. Configure the same operator-selected relay URLs on the host and client,
   using `NetConfig::relays`, and set `relay_fallback` to `false`.
2. Create one `Scope` from the game's ID, compatibility number and config.
   Start the host normally. Call `enable_public_discovery` once it emits
   `HostEvent::Ready` and the player or operator has opted into listing.
3. Construct a `Browser` with the same scope and poll it alongside the game.
   Show the host, room key and advertised seats as needed. Call `Listing::join`
   on the selected entry, then poll the returned `ClientHandle` for normal
   Fray connection events. Pick rooms according to the game's own policy.
4. Call `disable_public_discovery` when the operator takes the room private.
   For a temporary pause in admission during play, use `set_open(false)`.
   Use a runtime identity intended to be public for advertised rooms.

```rust
use std::path::Path;

use fray_net::discovery::{Browser, PublicOpening, Scope};
use fray_net::{ClientHandle, HostEvent, HostHandle, Identity, NetConfig, PublicKey};

fn discovery_config(data_dir: &Path, relay_url: &str) -> Result<(NetConfig, Scope), String> {
    let mut cfg = NetConfig::new(data_dir, "my-game/net-v2");
    cfg.relays = vec![relay_url.to_owned()];
    cfg.relay_fallback = false;
    let scope = Scope::new("org.example.my-game", 2, &cfg)?;
    Ok((cfg, scope))
}

// Call from the host's event loop once public play has been enabled in the game.
fn advertise_after_ready(
    host: &HostHandle,
    event: &HostEvent,
    scope: &Scope,
) -> Result<Option<PublicOpening>, String> {
    match event {
        HostEvent::Ready { .. } => host.enable_public_discovery(scope.clone()).map(Some),
        HostEvent::Failed { reason } => Err(reason.clone()),
        _ => Ok(None),
    }
}

// Keep the returned browser open while the lobby picker is visible.
fn browse(scope: Scope, cfg: &NetConfig) -> Result<Browser, String> {
    Browser::new(scope, cfg)
}

fn join_selected_room(
    browser: &mut Browser,
    cfg: &NetConfig,
    player: &Identity,
    host_key: PublicKey,
    room_key: PublicKey,
) -> Result<Option<ClientHandle>, String> {
    browser
        .poll()
        .find(|room| room.host_key() == host_key && room.room_key() == room_key)
        .map(|room| room.join(cfg, player))
        .transpose()
}
```

Start and poll the host as usual with `fray_net::host` and `HostHandle::poll`.
Keep the returned `PublicOpening` while public admission is enabled. For a
game with an allowlist, match `Admission::Invite(id)` in `HostEvent::PeerJoined`
to `opening.admission_id`, then check the peer's credentials before handing
them game state or accepting gameplay messages. A game can advertise several
rooms from one `Listener` by enabling discovery on each ready `HostHandle`.
Represent a selected listing by both keys so two rooms from the same runtime
identity remain distinct. If a listing expires before selection, wait for
another renewal or let the player pick another room.

See the [starter source](../examples/starter/src/main.rs) for complete loops
and [Fray's getting-started guide](getting-started.md) for game messages.

## Event kinds

| Kind | Purpose | Event signer | Indexed tags |
| --- | --- | --- | --- |
| `24787` | Open public room with free seats | Host's Fray runtime key | `t` compatibility topic, `p` room offer key |
| `20910` | Encrypted join offer | Joiner's throwaway key | `t` room offer topic |
| `20911` | Encrypted join answer | Listed room offer key | `p` joiner's throwaway key |
| `24786` | Released Winter Grid Quick Play listing | Dispatch runtime key | `t` legacy game topic |

## Listing

A host explicitly enables discovery for one open room. It generates a fresh
secp256k1 offer keypair and a random 32-byte admission token for this public
opening. Keep the private key and token out of the listing. Sign a kind
`24787` event with the host's Fray runtime identity. This kind is provisional.

The event has exactly these two tags in this order.

```json
[
  ["t", "fray-v1:<game-id-hex>:<game-version>:<fray-version>:<app-tag-hex>"],
  ["p", "<room-offer-public-key-hex>"]
]
```

`game-id-hex` encodes 1–96 UTF-8 bytes of the stable game ID, which a publisher
can namespace with its reverse-DNS name. `app-tag-hex` encodes 1–128 UTF-8 bytes
of the exact Fray `NetConfig::app_tag`. Both encodings use lowercase hexadecimal
with no Unicode normalisation or case folding of the inputs. `game-version`
is the game's compatibility version. `fray-version` is Fray's
`NET_PROTOCOL_VERSION`. Both use unsigned decimal `u32` with no leading zeros
except `0`. Choose a new game version when the gameplay messages become
incompatible. These fields narrow search to peers that speak the same protocol.

For `org.example.my-game`, game version `2`, Fray protocol `7` and app tag
`my-game/net-v2`, the exact topic is the following single string.

```text
fray-v1:6f72672e6578616d706c652e6d792d67616d65:2:7:6d792d67616d652f6e65742d7632
```

The `p` value is the room's 32-byte x-only public key in 64 lowercase hex
characters. It identifies both the room opening and the offer recipient.
The event `content` is one ASCII digit `1` to `8`, giving available remote
player seats. Use `8` when eight or more seats are free. The running host
decides whether space remains when a join arrives.

## Browse and renew

Subscribe live with `{"kinds":[24787],"#t":["<topic>"]}`. A complete [NIP-01]
request using the example topic is below. The filter omits `limit` because the
subscription relies on live deliveries of ephemeral events.

```json
["REQ", "my-game-discovery", {"kinds": [24787], "#t": ["fray-v1:6f72672e6578616d706c652e6d792d67616d65:2:7:6d792d67616d652f6e65742d7632"]}]
```

Validate the event ID, Schnorr signature, kind, exact tag shapes, scope and
free-seat count. Reject listings older than eight seconds or ahead of the
client clock by more than five seconds. Deduplicate by
`(event.pubkey, room offer public key)`. A newer
`created_at` wins. For equal timestamps the lexicographically smaller event
ID wins. Drop expired entries, bound retained rooms and concurrent joins,
and re-establish the live subscription after a relay reconnect. The Rust
browser retains up to 64 rooms and admits at most 64 listing events per signer
per ten seconds. Schedule renewals within that shared budget when running
many rooms under one identity. A valid event proves which runtime key signed
it. Games may use their own trusted host lists.

Renew every two to three seconds while open and with seats available,
staggered across rooms. Send the room's offer subscription before publishing
a listing. Suspend listing renewals and retry if the subscription cannot be
queued.
Stop renewing when full, closed or offline. A missed event is replaced by a
later renewal and the browser expires stale entries locally. Disabling public
admission revokes the token for new peers immediately and stops answering for
the offer key. Enabling it again generates a new key and token. A temporary
`set_open(false)` pause defers new joins and renewals for the current opening.
No listing is required for rooms using private invites, codes or LAN.

## Join

Use the same relays as discovery. The joiner creates a fresh throwaway key
and session ID, then subscribes with `{"kinds":[20911],"#p":["<joiner-key>"]}`.
Send a Fray kind `20910` offer with exactly one tag
`["t", "fray-public-v1:<room-offer-public-key-hex>"]`. Its JSON payload has
`v` (Fray wire version), `session` (32 lowercase hex characters from 16
random bytes), `pubkey` (lowercase hex of the event signer), `candidates`
(an array of objects with string `kind` and `addr` fields) and `sent_at`
(unsigned Unix seconds). Seal it with [NIP-44] v2 to the room offer key.
The host verifies the event, decrypts it, checks the session format and
signer, and rejects a `sent_at` more than 120 seconds from its clock.

Candidate kinds are `lan`, `v6`, `upnp` and `stun`. The address is a UDP
socket address with a port and brackets around IPv6, such as
`192.0.2.20:7442` or `[2001:db8::20]:7442`. Fray reads up to eight candidates
per offer or answer. See the [Fray rendezvous implementation](../crates/decented-net/src/rendezvous.rs).

The host sends a kind `20911` Fray answer on the joiner's `#p`, encrypted with
NIP-44 v2 to the joiner's throwaway key and signed with the room offer key.
The answer has `v`, `session`, `candidates`, and `sent_at` with the same types,
plus `accepted` (boolean), `reason` (a string or null), and `host_pubkey`
(lowercase hex of the runtime identity). Refusal reasons include `full`,
`closed` and `version`. An accepted public answer also carries `admit`, the
opening's 32-byte admission token in 64 lowercase hex characters. A refusal
omits `admit`. The Rust host stops answering public offers while closed, so
an in-flight join may time out. Require exactly one tag `["p", "<joiner-key>"]`
with the joiner's lowercase hex key. Verify the event, recipient, echoed
session and `sent_at` within the same 120-second window.
Check the answer signer against the listing's room key and its `host_pubkey`
against the listing signer before acting on an acceptance or refusal. An
accepted answer must use the local Fray wire version.

Use the admission token in the [connection-bound QUIC hello proof](public-join-quic-v7.md).
The host verifies it against the current room's token and reports an
`Admission::Invite` with the public opening's `admission_id`. A shared listener uses
the proof to route to the correct room and the host rechecks admission when
seating the peer. The signed QUIC welcome must prove the listing's host key
and name the room offer key that signed the answer, before the joiner sends
its identity. The room token may be shared by a player who received it, so
applications with their own admission rules still apply them.

## Relay and privacy

Any relay used for this profile must accept and fan out these three kinds to
live subscriptions filtered by `#t` and `#p`. An opt-in ForgeSworn Node serves
them on `/fray/relay`. The Node profile uses 8 KiB WebSocket messages. Keep
event frames within the limits of the relay you select.

Relays see public listings, keys, event correlation and connection metadata.
The two peers can see each other's gameplay candidates. The public listing
gives relay observers no decryption key for the public offer or answer. A
relay can retain observations even though these kinds are ephemeral. Use
`./bin/forgesworn-node verify --fray-relay --public-host NODE_HOST` to check
the Node WebSocket. Add `--public-ipv6 ADDRESS` to check WSS directly over
IPv6. A direct IPv6 gameplay path requires dual-stack Fray sockets, a usable
IPv6 route and UDP permitted by the peers' firewalls. Read
`LinkStats::udp_address_family` after connecting to verify the live gameplay
route. The starter prints it on the `link` line. IPv4 behind carrier-grade
NAT may work via hole punching or an already reachable host. Test UDP from
the player's actual network. Fray reports a connection failure when none of
its candidates yields a path. The Nostr relay carries setup events only.

## Winter Grid compatibility

Released Winter Grid clients use kind `24786`, one tag
`["t", "winter-grid/quick-play-v8"]`, and one digit `0` to `7` for players
waiting. The ForgeSworn Node supports that legacy queue on the same relay
and `/winter-grid/relay` alias. The legacy protocol exposes the joiner's
offered addresses to relay observers. Games adopting this draft use the
separate v1 listing and join path defined above.

## Conformance

[Fixed vectors](../crates/decented-net/tests/fixtures/public-discovery-vectors.json)
were generated with JavaScript `nostr-tools`. Use the fixture's `created_at`
as the verification clock. Verify `listing` under `game`, `game_version` and
`app_tag`. Open `offer` with `room_secret`, and `answer` and `refusal` with
`joiner_secret`. Check the echoed `session`, the accepted `token` and the
absence of an admission token in the refusal. These values are for tests.
Run `cargo test --locked -p fray-net discovery::tests` to verify the vectors
and the Rust discovery lifecycle.

The [Go conformance client](../examples/discovery-go) tests the full direct
join independently. Given a Rust Starter room and a Node relay, it verifies
the listing and answer, authenticates the host, obtains a seat, and verifies
that a position it sent appears in a state datagram. It needs a direct UDP
candidate it can reach.

## Game integration checklist

Run these checks with your game builds and the relay you intend to use.

| Check | Expected result |
| --- | --- |
| Open a room with public discovery enabled and join it from a compatible client. | The room appears, the host identity verifies and the client exchanges real gameplay messages. |
| Change the game ID, game compatibility number or Fray app tag on the client. Include a case-only difference. | The client sees no listing for that host's room. |
| Run two rooms using one host identity and select each in turn. | Both appear with distinct room keys. Each join reaches the selected room. |
| Fill a room or pause admissions, then free a seat or reopen it. | The listing ages out within its freshness window. A renewed listing appears once an open seat is available. |
| Disable discovery, then enable it again. | Existing peers keep playing, the old opening stops admitting new peers and the reopened listing has a new room key. |
| Briefly interrupt the relay connection while the room remains open. | The browsing client sees renewals again after reconnecting. |
| Join from the networks you support, including the actual IPv6 and carrier-grade NAT paths where applicable. | The selected QUIC path carries gameplay at the expected latency. Record relay reachability and gameplay separately. |

If the room list stays empty, check the effective relay URLs, the host's
`Ready` event, kind `24787`, the derived topic and both clocks. If a join
stalls while the listing keeps renewing, check that the relay forwards both
rendezvous kinds under the expected tags. If an answer verifies and QUIC
still times out, check the selected peers' UDP reachability and firewall
rules. Fray exposes connection progress and failures through `ClientEvent`.

[NIP-01]: https://github.com/nostr-protocol/nips/blob/master/01.md
[NIP-44]: https://github.com/nostr-protocol/nips/blob/master/44.md
