# Fray

> Join the fray.

Fray is a poll-driven Rust transport for small realtime multiplayer games. Games supply their own rules, simulation and messages. The initial implementation is extracted from the transport already shared by Twang and Stampede, with the same wire format, authentication, defaults and limits.

**Needs:** Rust, as a git dependency. LAN only, or internet via QUIC, STUN and Nostr relays; NetConfig::lan_only() turns relays and STUN off. No game server, no money.

**Status**. Fray provides shared transport, migration state machines and Keep-join helpers. The pure authority interface is available in `fray-session`. The opt-in sandboxed Keep path is being qualified in Ingle. Host election improvements, peer assistance and Godot bindings remain future work. The transport uses wire v7 and supports up to eight player seats by default. A host can opt in to rooms of up to 255 seats (`NetConfig::max_room_players`). Host migration is limited to eight seats. Reliable messages default to 1,024 bytes and can be configured up to 1 MiB for apps without migration. Datagrams stay capped at 1,024 bytes. Phone hosts reserve one local seat by default. A dedicated host can expose all eight default seats to remote players. The development targets remain the S/M/L profiles with ceilings of 8/16/32 players. [Fray Netlab](crates/fray-netlab/README.md) exercises dedicated 16-seat rooms under specific network conditions. This covers the workloads in the Netlab report. Full M/L profile support remains future work.

## Packages

| Package | Directory | Responsibility |
|---|---|---|
| `fray-net` | `crates/decented-net` | QUIC reliable messages and datagrams, Nostr rendezvous, LAN discovery, NAT candidates and virtual links |
| `fray-relays` | `crates/decented-relays` | Relay ordering, health, retry schedules, fallback and a shared process-wide pool |
| `fray-session` | `crates/fray-session` | Game-session state machines with no I/O: host migration, recovery, membership and the room-code format. `fray-net` re-exports them |
| `fray-keep` | `crates/fray-keep` | What a game needs to join a Keep by invite link: the link and finding it in pasted text, the saved-Keeps list (`keeps.json`) and the return-pass rule. Each game keeps its own wire format and words |

The legacy directory names preserve the existing source-layout tests. New applications import `fray_net` and `fray_relays`; the session types can also come straight from `fray_session`. Existing consumers can keep their source imports using Cargo dependency aliases.

## Getting started

New to Fray? Run the [starter](examples/starter), a tiny game with its own message format, then follow [getting started](docs/getting-started.md) to add the same loop to your game. Coding assistants can use the [rule sheet](docs/coding-assistants.md) to check what they generate.

## Try a LAN host

The packages are not published. From a neighbouring Rust project:

```toml
[dependencies]
fray-net = { path = "../fray/crates/decented-net" }
```

```rust
use fray_net::{HostEvent, Identity, NetConfig, RoomInfo};

fn main() {
    let config = NetConfig::new("test-data", "my-game").lan_only();
    let identity = Identity::ephemeral();
    let host = fray_net::host(&config, &identity, RoomInfo {
        name: "Test room".into(),
        max_players: 8,
    });
    loop {
        match host.poll() {
            Some(HostEvent::Ready { .. }) => println!("Ready: {}", host.code()),
            Some(HostEvent::Reliable { peer, bytes }) => host.send_reliable(peer, bytes),
            Some(HostEvent::Failed { reason }) => panic!("Host failed: {reason}"),
            _ => std::thread::sleep(std::time::Duration::from_millis(4)),
        }
    }
}
```

This creates a transport identity and echoes reliable bytes; it does not implement a game's admission policy or validate a persona credential. Configure the same app tag in compatible peers, discover the room through `lan_browse`, then use `join_lan`. APIs remain non-blocking; the network runtime stays inside the library.

See [transport v6](docs/transport-v6.md) for the compatibility inventory and [security notes](crates/decented-net/SECURITY.md) for room-code and identity limitations. A room code is an invitation mechanism, not proof of a friend's identity.

## Invites

A host that has relays (a home "Keep") can also admit people by invite, next to
its 6-letter code. The host makes a 32-byte random secret, calls
`host.add_invite(secret)` (it returns an `InviteId`; `remove_invite(id)` revokes)
and puts the secret and `host.runtime_key()` in a link. The joiner calls
`fray_net::join_invite(&config, &identity, &secret, host_key)`. It finds the
host over the relays the way a code join does, so the link holds no address and
a revoked invite gets no answer. It only joins the host whose key is in the
link. `HostEvent::PeerJoined { admitted_by, .. }` says whether a peer came in by
`Admission::Code`, `Lan`, `Invite(id)` or `Other`. A host holds at most 256
invites; see the security notes for the design.

## Public game discovery

Games that offer public play can list open rooms on an operator-selected
Nostr relay. The [draft discovery protocol](docs/public-discovery.md) and
`fray_net::discovery` let several games and rooms share one relay. Listings
are scoped to the game, its compatibility version and the Fray protocol.
The starter game exercises the flow with `--public-relay URL` on both sides.

## Dedicated game host

Set `NetConfig::host_has_player = false` when the game authority has no local
player. This exposes eight remote connections and advertises zero players in
an empty room. The default remains `true`; authentication and wire v6 stay the same.

Stampede's `race-session` integration provides `stampede-headless`: an eight-bot
CPU benchmark, eight-client localhost QUIC smoke check and an explicitly selected,
bounded LAN test host. See the game's `docs/api/race-session.md` for commands.
It uses ephemeral synthetic signed credentials for tests. It is a native development
process, with no Keep control service, production credentials or sandbox.

## Development

```sh
cargo test --workspace --locked
cargo fmt --all --check
```

The copied transport tests include socket, rendezvous and virtual-link cases. Consumer acceptance also runs the games' unchanged tests and Twang's existing headless bot match. Test results do not establish real-phone NAT reachability or Keep sandbox security.

## Licence and contributions

MIT. The transport's [NOTICE](crates/decented-net/NOTICE) preserves its AxeNStax source lineage and licence. The relay package retains its [upstream licence](crates/decented-relays/LICENSE). See [CONTRIBUTING.md](CONTRIBUTING.md).
