# Transport v6 inventory

The initial extraction preserves `NET_PROTOCOL_VERSION = 6`, independently of Rust package version `0.1.0` and each game's protocol. The implementation and its existing tests are the compatibility reference. This inventory is a starting point for a community protocol draft; it does not claim an independently implemented interoperable peer yet.

Sources below are relative to `crates/decented-net/src/`. Twang and Stampede keep their own payload formats and application admission policies.

| Surface | Existing contract | Source |
|---|---|---|
| Namespacing | Caller-supplied app tag; QUIC ALPN is `<app_tag>/dnet6`; rendezvous derivation and LAN filtering include the app tag | `lib.rs`, `quic.rs`, `room.rs`, `lan.rs` |
| Room codes | Six letters, alphabet `ABCDEFGHJKLMNPQRSTUVWXYZ`; input normalisation ignores spaces/dashes | `room.rs` |
| Room derivation | Argon2id v0x13, 19 MiB, two passes, one lane, 32-byte output; salt `<app_tag>-room-v3:<UTC day>` | `room.rs` |
| Rendezvous | Nostr kinds 20910 and 20911; signed events, NIP-44 ciphertext; offer filtered by `t`, answer addressed by `p`; answer binds join session and host key | `rendezvous.rs`, `client.rs`, `host.rs` |
| Rendezvous bounds | Clock skew at most 120 seconds; ciphertext at most 16 KiB; session IDs are 32 lowercase hex characters; at most 8 candidates | `rendezvous.rs` |
| QUIC admission | Hello proves admission; signed Welcome proves the host on the TLS session; Identify proves the joiner's runtime key; Accepted seats the peer | `quic.rs` |
| Reliable frames | One stream per peer; little-endian u32 byte length followed by payload; application frame cap 1024 bytes, checked before allocating a received body | `quic.rs`, `lib.rs` |
| Lossy messages | QUIC datagrams with payload at most 1024 bytes; no game-level delivery or ordering guarantee | `quic.rs`, `lib.rs` |
| Room capacity | 2–8 configured players, including one local host seat; at most 7 remote connections in the initial extraction | `host.rs`, `lib.rs` |
| LAN discovery | Default UDP port 7715; fixed magic followed by JSON beacon; app/version filtering; browser entries expire after 5 seconds | `lan.rs`, `lib.rs` |
| LAN identity | Beacon token admits nearby joiners (proved from a source off the LAN it is reported as `Admission::Other`, not `Lan`); dial uses the packet's source IP and advertised QUIC port, not an arbitrary address claimed inside JSON | `lan.rs`, `client.rs` |
| Identity metadata | Optional raw persona attestation, at most 2048 bytes; up to three sanitised public `wss://` inbox relay URLs, covered by connection proofs | `identity.rs`, `quic.rs` |
| Resource bounds | Reliable receive queue 256 messages per peer; lossy receive queue 64; overflow disconnects or drops according to delivery class | `host.rs`, `client.rs`, `quic.rs` |
| Virtual transport | Caller-supplied bounded byte links carry QUIC packets; used by the games' Bluetooth integration and tests | `virt.rs` |

The SHA-256 derivation labels remain `decented-net/room-v2/tag\0`, `decented-net/room-v2/key\0`, and `decented-net/room-v2/admit\0`, each followed by the 32-byte Argon2id master. The tag is the first 32 hexadecimal characters of its digest. Their legacy names remain deliberately unchanged by the package rename.

## Relay pool

`fray-relays` retains the original priority order, URL normalisation, health reporting, shared pool and retry intervals: 5 seconds, 15 seconds, 45 seconds, then 120 seconds. Configured relays are preferred; built-in fallback behaviour is unchanged. The defaults are `wss://relay.damus.io`, `wss://nos.lol`, and `wss://relay.primal.net`. Default STUN endpoints are `stun.l.google.com:19302` and `stun.cloudflare.com:3478`.

Applications can supply a `RendezvousRelay` for Nostr setup events. All relay-pool consumers in one process must resolve the same package to share settings and health through `RelayPool::global()`.

## Authentication and privacy

Runtime-key authentication does not verify a persona attestation. Games must apply their own credential/admission checks before trusting metadata. Twang and Stampede retain their existing checks in this extraction.

LAN beacons and room names are discoverable on the local network. Knowing a room code permits an admission attempt; the memory-hard derivation raises guessing cost but does not turn the code into a high-entropy secret. Nostr observers can see setup metadata even though payloads are encrypted. Read the copied [security notes](../crates/decented-net/SECURITY.md) before making stronger privacy claims.

## Beyond the initial extraction

The additive dedicated-host option `NetConfig::host_has_player = false` changes
seat accounting only: an empty beacon reports zero players and a room of eight
can accept eight remote clients. Its default is `true`, preserving the initial
host-plus-seven behaviour. The option also reaches virtual hosts through their
shared initializer. It is local configuration, with no new wire fields or v6 bump.

There is no host migration, reachability-based election, full-checkpoint transfer, authority component or Keep sandbox in this wire. An operator-run relay can forward the encrypted QUIC datagrams without adding a relay protocol to the wire. Neither Link nor mesh is wire-compatible merely because it also connects peers. Any later change must specify its own negotiation/versioning, admission guarantees, bounds and failure cases, with fixtures and consumer acceptance.

## Operator-run UDP fallback

In current Fray, a host can set `NetConfig::advertise_relay` to one public UDP
ingress on a node the operator controls. The node routes that port to the
host's fixed `quic_port` through a private tunnel that the host opens
outbound. Both players can be behind restrictive NATs. The joiner still enters
the room code and needs outbound UDP to the node. Set
`additional_relay_ingresses` on the same config to offer more regions.
Each ingress must reach the same authority. Unique direct and relay entries
together have a limit of eight. The same rules apply to a shared listener.

The ingress is a `relay` candidate in the encrypted answer. The joiner tries
direct candidates on their usual schedule. It dials the relay 600 ms after the
last direct candidate starts, or sooner if all direct attempts fail. With
only relay candidates, it dials immediately. All configured ingresses
race together once fallback starts. Each contacted operator sees the
joiner's address even when another route wins. A verified direct welcome
wins immediately. With multiple ingresses, the joiner allows up to 40 ms
from the first verified relay welcome for alternatives. It compares QUIC
RTT, change in the RTT estimate since handshake, packet loss fraction and
then advertisement order. These brief samples cannot predict sustained
gameplay jitter. Losing connections close before the joiner identifies
itself. Fray reports `PathKind::Relayed` when the relay wins. A failed relay dial
leaves any outstanding direct dials running. The normal eight-second
connection-race limit and the existing admission and host checks apply.

The node forwards encrypted QUIC. It sees player addresses, traffic sizes and
timing. The Nostr relay sees setup events and their metadata. The UDP ingress
is operator-selected, and its private tunnel keys stay with the endpoints.
Older room-code joiners treat the unfamiliar globally routable candidate as
a generic `Direct` path.
New joiners only send the `Relayed` hello on a candidate labelled by the host.

### Route an ingress on your own node

1. Use a reachable node and a private WireGuard peer for the game host, with
   each endpoint allowing only the other's tunnel address. The host initiates
   the connection to the node's WireGuard UDP port. Enable a persistent
   keepalive on the host peer if its NAT expires idle mappings.
   [WireGuard quick start](https://www.wireguard.com/quickstart/)
2. On the node, enable forwarding and map one public UDP port to the game
   host's tunnel address and fixed QUIC port. Source-NAT those packets to the
   node's tunnel address so that host replies return on the same tunnel. Scope
   the rule to the chosen public interface, destination IP and UDP port, and
   allow only that traffic and its replies in the forwarding firewall. The
   host firewall needs to accept that port from the node's tunnel address.
3. Set `quic_port` to the game host's port and `advertise_relay` to the node's
   public ingress address and port. For a shared `Listener`, set the same two
   fields on `ListenerConfig`. Set `advertise_only` when the ingress should be
   the sole advertised route. For mixed direct and relayed play, leave it off.

Keep signalling and UDP ingress configuration independent. A private
signalling relay that requires authentication needs a `RendezvousRelay`
implementation with the corresponding admission support. See the
[Netlab room-code checks](../crates/fray-netlab/README.md#udp-relay-fallback)
for verification before sharing the room.
