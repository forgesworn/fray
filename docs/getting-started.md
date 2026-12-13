# Getting started

Fray is a poll-driven Rust transport for small realtime multiplayer games. It carries your game's messages, finds a host and keeps the connection alive. Your game keeps its own rules, message formats and simulation.

This guide has two halves. First, run the starter game and watch two processes talk. Then add the same loop to a game of your own.

The packages are not published. Use a path or a pinned git revision, as shown below. Nothing here makes Fray a standard, and nothing here promises a connection on every network.

## Run the starter on one machine

The starter is the package `fray-starter` in [`examples/starter`](../examples/starter). It is a tiny game with its own hand-written byte protocol: a client says hello with a name, the host answers with a player number, clients send their position as datagrams, and the host sends everyone's positions back. Both sides handle the other going away.

You need a Rust toolchain. The current dependency tree needs Rust 1.88 or later.

From the root of the Fray checkout, open two terminals. In the first:

```sh
cargo run -p fray-starter -- host --name Table
```

The host prints a room code, a LAN port and a LAN token:

```text
Room code: ABCDEF
LAN port: 45217
LAN token: <64 hex characters>
Join from another terminal with: fray-starter join --addr 127.0.0.1:45217 --token <64 hex characters>
```

In the second terminal, join. With no address, `join` listens for the host's LAN beacon and joins the first room it hears:

```sh
cargo run -p fray-starter -- join --name Ada
```

The client prints what it sees: the join stages, `welcome: you are player 1`, and snapshots of every player. The host prints `player 1 joined: Ada` and, once a second, where it last saw that player. Stop the client with `--seconds 5` (or let the host go): the host prints `player 1 left: Ada (Left)`. Ctrl+C kills the client without a goodbye, so the host reports `TimedOut` after about 6 seconds instead. Add `--until-empty` to the host and it exits once its last player has gone.

If the beacon is not heard, join by address instead, using the line the host printed:

```sh
cargo run -p fray-starter -- join --name Ada --addr 127.0.0.1:45217 --token <token>
```

[`examples/starter/check-loopback.sh`](../examples/starter/check-loopback.sh) runs this as two real processes on loopback, under timeouts, and checks what each one printed. The integration tests in [`examples/starter/tests/loopback.rs`](../examples/starter/tests/loopback.rs) run a host and a client in one process. Neither needs the internet.

## Run it on two machines on one LAN

Build the starter on both machines. On the first:

```sh
cargo run -p fray-starter -- host --name Table
```

On the second, on the same network:

```sh
cargo run -p fray-starter -- join --name Ada
```

The host broadcasts a UDP beacon on port 7715 (`DEFAULT_LAN_PORT`) and the joiner listens for it. Pass `--lan-port` to both sides to use another port. A room disappears from the joiner's list if its beacon has not been heard for 5 seconds. Then the joiner dials the host's address over QUIC. The host picks a free UDP port for that when it starts and prints it as `LAN port`.

If the joiner finds nothing, check the usual causes: a firewall blocking UDP on either machine, Wi-Fi that isolates clients from each other, or a VPN that sends local traffic into its tunnel. Then join by address, with the host's LAN address and the token it printed. This example uses a documentation address:

```sh
cargo run -p fray-starter -- join --name Ada --addr 192.0.2.20:45217 --token <token>
```

The LAN token is what admits a LAN join, and it is also in the beacon, so anyone on the LAN can read it.

### If a VPN swallows local traffic

On a phone, a VPN can send LAN traffic into its tunnel, so the beacon and the QUIC dial never arrive. Fray handles this through a hook the app provides: `NetConfig::lan_socket_hook` binds each local socket to the Wi-Fi network. After the hook runs, `fray_net::lan_blocked()` is `true` if the platform refused. In that case show the player `fray_net::VPN_BLOCKS_LAN`. `fray_net::check_lan_binding(&config)` runs the hook once on a throwaway socket and returns the same answer, so you can check when a screen opens. The starter runs on a desktop and sets no hook.

## Add Fray to an existing game

### The dependency

The packages are not published. From a neighbouring checkout, use a path:

```toml
[dependencies]
fray-net = { path = "../fray/crates/decented-net" }
```

Or pin a git revision. Cargo finds the package named `fray-net` inside the repository:

```toml
[dependencies]
fray-net = { git = "https://github.com/forgesworn/fray", rev = "<a commit hash>" }
```

Import it as `fray_net`. Pin a revision rather than a branch, so an update is a choice you make.

### Poll from the frame loop

Fray's API is synchronous and does not wait on the network. The only calls that block are shutting a handle down and dropping one, covered below, and the event waiter, which a loop with no display to pace it can use in place of sleeping (see [Waiting for an event](#waiting-for-an-event)). Work that takes time happens on a runtime inside the crate and comes back as events from `poll`. Your game never starts that runtime, never enters it and never awaits anything from Fray.

Each `poll()` on a Fray handle returns one event, so a frame drains the handle with `while let Some(event) = handle.poll()`. The starter's `HostSession::poll` and `ClientSession::poll` do this, and return the game's own notes. The host loop polls, reacts, then waits for the next event or scheduled update. This example is at the top of [`examples/starter/src/lib.rs`](../examples/starter/src/lib.rs). `cargo test -p fray-starter --doc` compiles it.

```rust
use std::time::{Duration, Instant};

use fray_net::{Identity, NetConfig, RoomInfo};
use fray_starter::{HostNote, HostSession, APP_TAG};

fn main() {
    let config = NetConfig::new("my-game-data", APP_TAG).lan_only();
    let identity = Identity::ephemeral();
    let room = RoomInfo {
        name: "Doc room".into(),
        max_players: 4,
    };
    let mut session = HostSession::new(fray_net::host(&config, &identity, room));
    let waiter = session.handle().waiter();
    let state_period = Duration::from_millis(50);
    let mut next_state = Instant::now();
    loop {
        let now = Instant::now();
        for note in session.poll(now) {
            match note {
                HostNote::Ready { code } => println!("Ready: {code}"),
                HostNote::PlayerJoined { player, name } => println!("{name} is player {player}"),
                HostNote::PlayerLeft { player, .. } => println!("Player {player} left"),
                HostNote::Refused { why } => println!("Refused a peer: {why}"),
                HostNote::Failed { reason } => {
                    eprintln!("Host failed: {reason}");
                    return;
                }
            }
        }
        if now >= next_state {
            session.broadcast_state();
            next_state += state_period;
            if next_state <= now {
                next_state = now + state_period;
            }
        }
        waiter.wait(next_state.saturating_duration_since(Instant::now()));
    }
}
```

A game paced by its display keeps this shape: it polls once a frame and does not wait inside the frame.

#### Waiting for an event

A dedicated host, a headless client or a game's own network thread has no display to pace it, and a loop that sleeps adds up to a whole sleep to every message it handles. Such a loop can wait instead. `HostHandle::waiter()` and `ClientHandle::waiter()` return an `EventWaiter`, and `wait(timeout)` blocks the calling thread until an event is ready for `poll` or `timeout` passes.

Drain `poll`, send updates when due, then wait only until the earliest local deadline. Advance the next send from its previous deadline to preserve the update cadence through small scheduling delays. If a full interval has already passed, send one current update and resume from there. The starter host also has a status report and an optional stop time. [Starter CLI](../examples/starter/src/main.rs)

```rust
        let mut wake_at = next_state.min(next_report).min(end.unwrap_or(next_state));
        if o.bulk_demo {
            let now = Instant::now();
            session.poll_bulk(now);
            wake_at = wake_at.min(now + Duration::from_millis(4));
        }
        waiter.wait(wake_at.saturating_duration_since(Instant::now()));
```

`wait` returns true when an event is ready, and returns at once while one is. It may return true and `poll` then return nothing (an event from a peer that has since been replaced is dropped by `poll`), so always drain with `poll`. When the handle is shut down or dropped, or its room or connection ends, a waiting thread wakes and every later call returns true at once, as a closed socket reads as ready, so stop the loop there (on `HostEvent::Failed`, `ClientEvent::Disconnected` or `ClientEvent::Failed`, or `EventWaiter::is_closed`), or it will spin. Once the waiter reads closed (`EventWaiter::is_closed`), the handle's final event is already queued: poll until `poll` returns nothing, then leave. A loop that watches `HostHandle::is_closed` instead stops on the `Failed` event or on `closed_by_listener()`, because the handle can read closed a moment before that event is queued. A virtual-link host reports its end by its `Failed` event only, so stop its loop on that event, not on `HostHandle::is_closed`. The waiter can be cloned and moved to another thread, and a thread that holds only the waiter asks `EventWaiter::is_closed` to tell the end from an event. A waiter belongs to one handle: after a reconnect or a host takeover, take a new one from the new handle. Try it with `fray-starter host --dedicated`.

A client has the same shape and ends when `is_finished()` says the join failed or the host went away. `lan_browse` returns a `LanBrowser` that you poll from the same loop; `join_lan` takes a `LanRoom` from it.

`HostHandle::shutdown` blocks for up to about one second so the close reaches the peers, and `ClientHandle::shutdown` for up to about 300 milliseconds. Dropping a handle does the same with shorter waits. Call them when the player leaves, not from inside a frame.

### Map events to game actions

`HostHandle::poll` and `ClientHandle::poll` return `Option<HostEvent>` and `Option<ClientEvent>`. The starter turns each event into a game action in one `match`. This is the host's, from `HostSession::poll` in [`examples/starter/src/lib.rs`](../examples/starter/src/lib.rs):

```rust
match event {
    HostEvent::Ready { code } => notes.push(HostNote::Ready { code }),
    HostEvent::Failed { reason } => notes.push(HostNote::Failed { reason }),
    HostEvent::PeerJoined { peer, .. } => {
        self.waiting.insert(peer, now);
    }
    HostEvent::PeerLeft { peer, reason } => {
        self.waiting.remove(&peer);
        if let Some(bulk) = &mut self.bulk {
            bulk.peer_left(peer);
        }
        if let Some(p) = self.players.remove(&peer) {
            notes.push(HostNote::PlayerLeft {
                player: p.number,
                name: p.name,
                reason,
            });
        }
    }
    HostEvent::Reliable { peer, bytes } => self.on_reliable(peer, &bytes, &mut notes),
    HostEvent::Lossy { peer, bytes } => self.on_lossy(peer, &bytes),
}
```

| `HostEvent` | What the game does |
|---|---|
| `Ready { code }` | Show the room code. |
| `Failed { reason }` | The room ended or never started. Tell the player and stop hosting. |
| `PeerJoined { peer, pubkey, admitted_by, .. }` | A connection is seated, but it is not yet a player. Wait for the game's own hello and apply the game's admission policy. |
| `PeerLeft { peer, reason }` | Remove the player. `reason` is `Left`, `TimedOut`, `Kicked` or `Error`. |
| `Reliable { peer, bytes }` | Decode, validate, act. Bytes from a peer are untrusted. |
| `Lossy { peer, bytes }` | The same, but one may be lost, repeated or late. Drop what is stale. |

The client handles events in `ClientSession::poll_notes`. It reads from the same event queue with optional receive timestamps.

```rust
let note = match event {
    ClientEvent::Progress { stage } => ClientNote::Joining(stage),
    ClientEvent::Connected {
        host_name, path, ..
    } => {
        self.path = Some(path);
        let hello = Message::Hello {
            name: self.name.clone(),
        };
        self.client.send_reliable(hello.encode());
        ClientNote::Connected { host_name }
    }
    ClientEvent::Failed { stage, reason } => {
        self.finished = true;
        ClientNote::JoinFailed(failure_text(stage, &reason))
    }
    ClientEvent::Reliable(bytes) if bytes.first() == Some(&BULK_CHUNK) => {
        if self.player.is_some()
            && !self.bulk_demo_complete()
            && bytes.len() == MAX_RELIABLE_LEN
            && bytes[1] == self.bulk_received
            && bytes[2..].iter().all(|byte| *byte == 0)
        {
            self.client
                .send_reliable(Bytes::copy_from_slice(&[BULK_RECEIPT, bytes[1]]));
            self.bulk_received += 1;
            continue;
        }
        ClientNote::BadMessage("unexpected bulk demo chunk".into())
    }
    ClientEvent::Reliable(bytes) => match Message::decode(&bytes) {
        Ok(Message::Welcome { player }) if self.player.is_none() => {
            self.player = Some(player);
            ClientNote::Welcome { player }
        }
        Ok(_) => ClientNote::BadMessage("unexpected message".into()),
        Err(e) => ClientNote::BadMessage(e.to_string()),
    },
    ClientEvent::Lossy(bytes) => {
        // Datagrams can arrive late, twice or not at all. Take only
        // a snapshot newer than the last one, and drop junk quietly.
        let Ok(Message::State { tick, players }) = Message::decode(&bytes) else {
            continue;
        };
        if self.last_tick.is_some_and(|last| !is_newer(tick, last)) {
            continue;
        }
        self.last_tick = Some(tick);
        ClientNote::State { tick, players }
    }
    ClientEvent::Disconnected { reason } => {
        self.finished = true;
        self.player = None;
        ClientNote::HostGone(gone_text(&reason))
    }
};
```

| `ClientEvent` | What the game does |
|---|---|
| `Progress { stage }` | Show how far the join has got. |
| `Connected { host_name, host_pubkey, .. }` | Connected and the host's welcome verified. Send the game's hello. |
| `Failed { stage, reason }` | The join failed. Show the `FailReason` (its `Display` is written for players). |
| `Reliable(bytes)` / `Lossy(bytes)` | Decode, validate, act. The host's bytes are untrusted too. |
| `Disconnected { reason }` | The host has gone. Return to the menu and say why. |

Match every variant explicitly. The event enums are not marked `#[non_exhaustive]`, so a wildcard arm would hide a variant added later.

### Your messages are yours

Fray delivers opaque bytes. The starter encodes four messages by hand in [`examples/starter/src/wire.rs`](../examples/starter/src/wire.rs): a tag byte, then fixed little-endian fields. It decodes defensively (unknown tag, truncated frame and trailing bytes are all errors) and uses a sequence number so a late datagram is dropped. A hello carries a protocol version of the game's own, separate from Fray's.

Use whatever encoding suits your game. Version it, and treat every inbound frame as hostile input.

### Limits

| Limit | Value | What happens past it |
|---|---|---|
| `MAX_PLAYERS` | 8 seats | `RoomInfo::max_players` is clamped to 2 through 8 (or through `NetConfig::max_room_players`, below) and includes the host's own seat. A joiner who arrives when every seat is taken fails with `FailReason::RoomFull`. The host's own seat counts while `host_has_player` is true. |
| `MAX_RELIABLE_LEN` | 1024 bytes by default | A larger `send_reliable` is dropped and logged; nothing is returned. A larger frame from a peer ends the connection. |
| `MAX_LOSSY_LEN` | 1024 bytes | A larger `send_lossy` is dropped and logged. |
| `MAX_DISCONNECT_REASON` | 200 bytes | A longer reason given to `disconnect_with_reason` is cut. |
| `MAX_INVITES` | 256 | `add_invite` returns an error. |

An app that needs bigger reliable messages can set `NetConfig::max_reliable_len`, from 1024 up to 1 MiB. Both ends must set the same value and there is no negotiation, so change your `app_tag` at the same time. Host migration only runs at the default size.

Datagrams give no promise of arrival, order or uniqueness. Send state you can afford to lose, and send a fresh copy soon.

Inbound queues are bounded. A host keeps up to 256 reliable messages (and 256 KiB) from each peer waiting for `poll`; a client keeps up to 1024 (and 1 MiB). One more disconnects the sender, so a game that stops polling loses its peers. Waiting datagrams are dropped once a host has 64 from a peer, or a client has 128.

### Rooms above eight

A game that needs a larger room asks for it: set `NetConfig::max_room_players` (2 to 255, default 8) on the host, and ask for that many seats in `RoomInfo::max_players`. A game that does not set it sees no change. 255 is the ceiling because the room size travels as one byte in the LAN beacon. What a larger room costs and rules out:

- **No host migration above 8.** A room of more than 8 seats can never be pinned for migration: `HostHandle::pin_session` refuses it with "a room of more than 8 players cannot be protected by host migration". If the host stops, the session ends. `MAX_PLAYERS` stays 8 and is still the largest room migration protects. `resume_host` applies the same check to the room it is asked to open, so a successor of 8 seats resumes whatever the size of the room it replaces.
- **Limitation: the refusal comes late.** `pin_session` is the only place a large room is refused, and by then the session has been armed with a standby and the game has drained its ordinary players, which the pin requires. The standby has the signed root, the full initial session image and the players' acknowledgements, and its watch on the original host is running. Fray stores none of it. If the game then stops replicating without telling the standby, the standby promotes, and a successor of 8 seats can resume the session. Nothing checks the size of the original room before arming. A game must not offer a migration descriptor for a room of more than 8 seats.
- **The host's upload grows with the room.** Fray has no broadcast for datagrams: the host sends each player its own. A 1,000-byte snapshot to each of N players 60 times a second is N times 480 kbit/s before packet overheads: 7.7 Mbit/s at 16 players, 61 Mbit/s at 128. That is past most home uplinks and phones well before 128. One datagram is at most 1,024 bytes, so a large room's game sends each player only what it needs to see, or several datagrams.
- **Memory for each seat.** A Fray client that sends floods or stops reading can make the host hold about 3 MiB for its seat, at the default bounds: 256 KiB of reliable and 64 KiB of datagrams waiting for `poll`, 1 MiB of reliable data waiting to send, and the QUIC stream and datagram buffers. A hostile client can make QUIC hold more than that, within fixed limits. Every Fray connection lets its peer open only the one two-way stream Fray uses, and no one-way streams, so what a connection can make QUIC hold is about 1.25 MB of unread stream data plus about 10 MB of sends the peer never acknowledges. The unread stream data is already inside the 3 MiB above, so a hostile seat's total is about 13 MB. This applies to rooms of every size, including 8, and every seat can do it, so a room's worst case grows with its seats. A connection still in its handshake holds no seat and needs no admission token: it can hold about 1.5 MB until the 8 s handshake deadline, and a room that is not pinned for host migration does not limit how many handshakes are pending at once. Typical use is far less than 3 MiB.
- **Joining by room code or invite is rate limited.** A host answers at most 16 new joiners by room code or invite in any 10 seconds and ignores the rest, who fail with `NoAnswer` and must try again. A 128-seat room filled by code takes over a minute. Joins by LAN beacon or address are not limited.
- **Two network threads.** Every connection in the process shares Fray's two network threads, so the host's processor time grows with the room.
- **A room on virtual links** (`host_virtual`) holds at most 32 links, so it is clamped to 32 seats whatever `max_room_players` says.
- **Measured capacity.** Netlab's `capacity` command measures larger rooms on loopback. Its 16-seat, 60 Hz WAN workload also passed with a dedicated host on home broadband and clients on cellular IPv4 CGNAT, using a temporary inbound UDP mapping at the host. See the [WAN field results](../crates/fray-netlab/wan-field-results.md) for the workload and path. Native IPv6 field testing is pending.

### Low latency

Datagrams wait in a send queue until the network can carry them, oldest first. When the link carries less than you send (a weak connection, or loss on a long path that makes congestion control cut the rate), the queue grows, and with the default 256 KiB it can hold seconds of old state. The player then sees the past, however fast the packets that do arrive.

For state that only matters when fresh, such as snapshots, set `NetConfig::lossy_send_queue_bytes` (2,048 bytes to 1 MiB, default 256 KiB). When the queue is full the oldest datagrams are dropped to make room for the newest. Each waiting datagram counts as its length plus 32 bytes (on a 64-bit target), so room for about two of your largest datagrams is two times (that size plus 32): 3,072 bytes holds two 1,000-byte snapshots, and at the 2,048 floor there is room for one full-size datagram. Each end sets its own; nothing on the wire changes. On a [`Listener`](../crates/decented-net/src/listener.rs) the bound is `ListenerConfig::lossy_send_queue_bytes`, one value for every room on it.

To see what a link is doing, call `HostHandle::link_stats(peer)` or `ClientHandle::link_stats()`. It returns a `LinkStats`: round trip in microseconds, congestion window, packets sent and lost, packet size, how full the send queue is, and counts of the lossy sends that overflowed the queue, were refused, or were dropped on arrival over the inbound cap. Packet loss is counted for what this end sent. Loss on the way in is yours to work out from your own sequence numbers. The starter's `join` prints one line of it when it leaves.

### Pace reliable bulk transfers

Optional transfers such as assets or full resyncs can compete with game
updates on a shared uplink. Use one [`BulkSender`](../crates/decented-net/src/bulk.rs)
per hosted room. Choose an aggregate payload rate, a bound on unsent room
bytes and a per-peer window of sent bytes awaiting a receipt. Allow room
for gameplay, QUIC overhead and other traffic when setting the rate. Rooms
on the same physical uplink need budgets that fit the connection together.

Split the transfer into numbered reliable chunks no larger than 1 KiB.
`queue` accepts a chunk or reports backpressure. Keep ownership of work you
plan to retry. Send gameplay and time-sensitive messages as usual, then
call `BulkSender::poll` with the current `Instant`. A call hands over at
most one eligible chunk, rotating between peers. Poll at least as often as
the desired chunk interval allows, or accept a lower effective rate.

For variable links, opt in with `BulkSender::new(…).with_adaptive_pacing()`.
The Starter bulk demo uses this mode. Poll before the first transfer as well
as during it. Every 250 ms the sender checks every player's smoothed RTT,
packet loss and lossy queue overflows. It reduces the room's bulk allowance
under pressure and raises it in eighths as links recover. `current_rate()`
reports the current payload ceiling in bytes per second. Without the opt-in
the ceiling stays fixed. Both modes leave reliable ordering, gameplay and
QUIC's own congestion controller alone.

When the remote game has accepted a chunk, send a receipt with its transfer
ID and sequence number. Have the sender validate that receipt and call
`acknowledge` once with the newly accepted payload length, including the
game's framing bytes. A stalled peer stops receiving bulk when its window
fills. Call `peer_left` on disconnect to release that peer's pending work.
Chunks already submitted share the ordinary ordered stream. A loss on the
stream can delay later reliable messages behind the outstanding chunks.

Try the [Starter](../examples/starter) with `fray-starter host --bulk-demo`
and a current Starter joiner. The client confirms all 32 chunks while
continuing to exchange positions and snapshots. See
[Netlab's gameplay and transfer measurements](../crates/fray-netlab/README.md#gameplay-during-a-reliable-transfer)
for workload comparisons and how to choose a budget.

### Namespacing with `app_tag`

`NetConfig::new(data_dir, app_tag)` takes your game's id. It namespaces room codes, the QUIC protocol name and the LAN beacon, so two apps built on Fray never find each other's rooms. There is no default. Choose a tag unique to your game, and change it when your own protocol changes in a way old builds cannot read. The starter uses `"fray-starter"`.

### Identity: ephemeral or persisted

Every peer has an `Identity`, a keypair that signs its side of the handshake. The host sees the joiner's public key in `PeerJoined`, and the joiner sees the host's in `Connected`.

- `Identity::ephemeral()` is new on every call and is never written anywhere. Each session, the player looks like a stranger.
- `Identity::load_or_create(&data_dir)` keeps the key in `data_dir/identity.key`, so a returning player has the same public key. Treat that file as a secret and keep it out of version control. The starter does this when you pass `--data-dir`.

A key proves that the peer holds it on this connection. It does not say who the person is. Persona attestations are carried with the identity, but Fray does not verify them: the game must.

## Ways to connect

| Path | Needs | Who can see it |
|---|---|---|
| LAN | Both devices on one network. Nothing from the internet. | Anyone on the LAN can hear the beacon: the room name, the code and the LAN token. |
| Room code | The host and the joiner can both reach Nostr relays. | The relays see the lookup (see below). |
| Invite | A host that can reach relays, and a link carrying a secret and the host's key. | The relays see the lookup, under tags derived from the secret. |
| Public discovery | A game that opts into public listing and a relay both peers can reach. | The relay sees the compatibility topic, host key, room key and available seats. |

### LAN

`NetConfig::lan_only()` removes the relays and STUN servers, and relay fallback with them. The host then never touches the internet. This is the starter's default. On the host side, `lan_beacon` controls whether the beacon is sent at all.

### Room codes over public relays

Without `lan_only()`, a host answers a six-letter room code on Nostr relays. `NetConfig::new` fills in `DEFAULT_RELAYS`, which are public relays, and `relay_fallback` tries them when every configured relay fails; an empty list means no relays. The starter's `--code` flag turns this on: the host prints a code, and `join --code --room-code ABCDEF` uses it.

To use a relay you select, pass `--code --code-relay "$RELAY_URL"` to both
`host` and `join`, and pass `--room-code` to the joiner. Use a `wss://` URL for a
remote relay. This option contacts only the selected relay for lookup. The relay
must allow Fray's encrypted offer and answer events (kinds `20910` and `20911`).
The host prints its connected relay count while the room runs. The count
measures WebSocket connections. A successful join confirms the event exchange.

For several signalling relays, repeat `--code-relay` on both peers in
priority order. Fray can connect to all listed relays. Specifying any
disables fallback to the built-in list. Each operator may observe the
lookup. Public listings still use the one chosen `--public-relay`.

Choose address discovery separately. Repeat `--stun` to replace the default
servers. Fray can ask every selected server and uses the first usable reply
per address family. Use `--no-stun` to avoid those queries altogether. On
the host, `--no-upnp` skips automatic port mapping and `--no-lan-beacon`
suppresses LAN announcements. These controls can reduce reachability.
They leave candidate exchange and direct connections enabled. They cannot
hide a home address or provide a tunnel.

For example, to use only the selected signalling services and no STUN,
with a host that skips router mapping and LAN announcements, run

```sh
fray-starter host --code --code-relay "$PRIMARY" --code-relay "$BACKUP" --no-stun --no-upnp --no-lan-beacon
fray-starter join --code --code-relay "$PRIMARY" --code-relay "$BACKUP" --no-stun --room-code "$CODE"
```

**Third-party relays see the lookup.** Per [the security notes](../crates/decented-net/SECURITY.md), a Nostr relay operator can see the room tag, the signer keys, timestamps, message sizes and the IP address of every client connected to it. The offer and answer are encrypted, but the offer is encrypted under a key derived from the code, and a determined observer can recover a day's codes within that day (see [room codes](../crates/decented-net/SECURITY.md#room-codes-protocol-v5)). That reveals the joiner's candidate addresses. After the lookup, game traffic uses QUIC. The host may also ask STUN servers for its public address and try a router port mapping (UPnP), which `lan_only()` avoids. A set `vpn_active` skips the port mapping but not STUN.

For a room hosted behind NAT, you can route a public UDP ingress on your own
node back to the host's fixed port over a private tunnel. Add
`--quic-port "$HOST_PORT" --relay-ingress "$INGRESS"` to the starter host
command and use the same room-code join command. Repeat `--relay-ingress`
to offer several regions behind the same host. Fallback contacts all offered
ingresses in parallel, exposing the joining IP address to each operator.
The match report's
`link.route` records `Relayed` when this path wins. To choose your own address
observer, pass `--stun "$STUN_HOST_PORT"` on both peers.
[Operator-run UDP fallback](transport-v6.md#operator-run-udp-fallback)

Fray tries several candidate addresses and hole punching. It does not promise a connection on every network. `FailReason::PunchFailed` is what a failure looks like.

### Choose a trusted Keep for a group

Starter can choose among already provisioned Keeps for up to eight players.
The host must support Starter's application tag and have registered the
corresponding passes with `add_invite` before the join.
Each player needs a persistent identity, a saved pass for the winner in
`keeps.json` and the same locally trusted match plan. Use a private file
prepared by the group after checking the owners' consent, each player's
trust decisions and current measurements over the intended routes. Never
feed an unverified network offer to this command. The file is not signed
or authenticated by Starter. It contains player and host identifiers.
Keep it private and leave invite secrets out.

```sh
fray-starter join --data-dir "$PLAYER_DIR" --code --code-relay "$RELAY_URL" --keep-plan "$PLAN"
```

Use lower-case 64-character hex runtime public keys for the placeholders
and a current expiry in Unix seconds. Each host needs one path per player.
Here is the shape of one candidate in a two-player plan.

```json
{
  "expires_at": 0,
  "players": ["PLAYER_A", "PLAYER_B"],
  "keeps": [{
    "host_key": "HOST",
    "owner_consents": true,
    "free_seats": 3,
    "paths": [
      {"player": "PLAYER_A", "trusted": true, "rtt_us": 15000, "jitter_us": 900, "loss_ppm": 0},
      {"player": "PLAYER_B", "trusted": true, "rtt_us": 47000, "jitter_us": 800, "loss_ppm": 500}
    ]
  }]
}
```

The selector requires owner consent, enough free seats and a trusted,
reachable path for every player. It compares worst round trip, worst jitter
and worst packet loss, in that order, then prefers more free seats. Exact
ties use the lowest public key. It rejects expired plans, missing local
membership and duplicate host or player keys. Each player selects before
checking the saved pass so a missing pass cannot silently split the group.
Only the winner gets an invite join. The existing pinned handshake verifies
the host before identification. No other guest passes are spent on probes.

### Public room discovery

Use the [public discovery integration guide](public-discovery.md) to let
compatible clients browse and join open rooms on a chosen Nostr relay.
It includes a two-terminal starter example, Rust integration code, the
kind `24787` wire format and verification steps for your game.

### Invites

A host that can reach relays can admit people by invite, next to its code. The host makes a secret, adds it, and puts the secret and its runtime key in a link. The joiner calls `join_invite` with both. The link holds no address, a revoked invite gets no answer, and a joiner only joins the host whose key is in the link. `HostEvent::PeerJoined` reports `admitted_by: Admission::Invite(id)`. Removing an invite does not drop anyone already in; the game decides whether to `kick` them. This example is from the top of [`examples/starter/src/lib.rs`](../examples/starter/src/lib.rs) and is compiled by `cargo test -p fray-starter --doc`:

```rust
use fray_net::{generate_invite_secret, Identity, NetConfig, RoomInfo};
use fray_starter::APP_TAG;

fn main() {
    let config = NetConfig::new("my-game-data", APP_TAG);
    let identity = Identity::ephemeral();
    let room = RoomInfo {
        name: "Invite room".into(),
        max_players: 4,
    };
    let host = fray_net::host(&config, &identity, room);
    let secret = generate_invite_secret();
    let invite = host.add_invite(secret).expect("the host holds too many invites");
    let host_key = host.runtime_key().to_bytes();
    // Put `secret` and `host_key` in a link. The joiner then calls:
    let join = fray_net::join_invite(&config, &identity, &secret, host_key);
    // Later: revoke the invite, and leave.
    host.remove_invite(invite);
    join.shutdown();
    host.shutdown();
}
```

An invite needs relays, so it does not work on a `lan_only()` host.

## Hosting choices

**A player host.** This is the default. The host's device runs the game and holds one of the seats (`host_has_player = true`, so seven remote players at most). If the host's process stops, clients see `Disconnected` and the session ends. Host migration state machines exist in `fray-session`, but this guide does not cover them.

**A dedicated host.** Set `NetConfig::host_has_player = false` and the host has no seat of its own. All eight seats (or every seat of a larger room, see [Rooms above eight](#rooms-above-eight)) are open to remote players, and an empty room advertises zero players. The code is otherwise the same. The starter's `host --dedicated` does this, and a test checks that no player 0 appears. A dedicated host still has to be reachable by one of the paths above.

**A Keep, hosted through Ingle.** Ingle is the reference runtime for hosting a game's authority in a Keep, a host run by a person or a community. It is still in qualification, and this guide promises nothing about it. What Fray has today is the joining side: `fray-keep` reads an invite link into the secret and host key that `join_invite` takes, and holds the saved-Keeps list. The README says where the Keep work stands.

## Troubleshooting

A failed join reports `ClientEvent::Failed { stage, reason }`. The `stage` says how far it got:

| `JoinStage` | What was happening |
|---|---|
| `Preparing` | Binding a socket and gathering our own addresses. |
| `FindingHost` | A room-code or invite join was reaching the relays and waiting for an answer. |
| `Connecting` | Trying the host's addresses, or dialling the LAN address directly. |
| `Handshake` | QUIC was up; verifying the host and waiting to be seated. |

| `FailReason` | What it means, and what to check |
|---|---|
| `BadCode` | Not six characters from the room-code alphabet. Case, spaces and hyphens do not matter. |
| `RelayUnreachable` | No relay could be reached. Check the internet connection, or the `relays` list. |
| `NoAnswer` | A relay was reached and no host answered. Check the code, that the room is open, and that both sides share a relay and the same `app_tag`. |
| `PunchFailed` | The host answered but no address connected. A network between the two may block it. |
| `RoomFull` | Every seat is taken. |
| `RoomClosed` | The host has closed the room to new players (`set_open(false)`). |
| `VersionMismatch` | The host runs an incompatible version. |
| `HostUnverified` | The host's signed welcome did not verify, or an invite's pinned key did not match. The join fails closed. |
| `HostConflict` | Two different keys answered one code. Someone else knows the code. Ask the host for a new one. |
| `NotAdmitted` | The host refused the code or LAN token, which may be stale after the room rotated it, or this key was kicked earlier. |
| `Network(text)` | A socket, runtime or protocol problem. At `FindingHost`, this can report that a relay rejected a join offer and Fray received neither an acceptance nor a host answer. |
| `NoLinkAnswer` | A virtual (Bluetooth) link opened but the host did not answer. Only applies to virtual links. |

Once connected, the client's `DisconnectReason` says why the host went:

| `DisconnectReason` | Meaning |
|---|---|
| `HostLeft` | The host shut down or closed the connection. |
| `Kicked` | The host removed this player and gave no reason. |
| `KickedWith(text)` | The host removed this player with a short reason, already cleaned for display. The starter uses this to say why a bad hello was refused. |
| `ConfirmTimeout` | The player stayed on a confirm screen too long. |
| `TimedOut` | Nothing was heard from the host within the idle timeout (6 seconds by default, `NetConfig::idle_timeout`). |
| `Error(text)` | The connection broke another way. |

A host sees the same ends as `PeerLeft { reason }`: `Left`, `TimedOut`, `Kicked` or `Error(text)`.

A process that is killed, rather than shut down, cannot say goodbye. Its peers see `TimedOut` after the idle timeout instead of `Left`.

## Security

A room code is an invitation, not an identity. Anyone who knows the code can ask to join, and the host can only see the key they prove. The code space is six letters, and the code is stretched, but it is not a strong secret.

Admission policy belongs to the game. Fray authenticates the connection and the host; it does not decide who may play. The starter shows the shape of a policy: a peer that has joined at the transport level waits for a valid hello, and the host drops it with a reason if the hello is bad or does not come within five seconds. Your game might check a name list, a ticket, a persona attestation or a host prompt. Use `kick` to remove and ban a key for the life of the room, `disconnect` to remove without a ban, `set_open(false)` to close the room to newcomers, and `rotate_code` to retire a code that has spread.

Read [the security notes](../crates/decented-net/SECURITY.md) before you make claims to your players about privacy or identity.
