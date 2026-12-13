# Mobile handover and recovery

A session can survive a change of network and still leave the player without
fresh state for a second. Check continuity and authenticated recovery separately.

## Repeatable local regressions

```sh
cargo test --locked -p fray-netlab --test mixed authenticated_room_recovers_after_
```

Each test joins one real QUIC client to a token-protected host through a
loopback UDP forwarder. The forwarder discards both directions for 250 ms,
then changes the source seen by the host. The cases cover a new IPv4 port,
IPv4 to IPv6 and IPv6 to IPv4. The forwarder never terminates QUIC. Each
case requires replies on both paths, fresh inputs and snapshots after the
gap, and a single seat with the original identity.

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
