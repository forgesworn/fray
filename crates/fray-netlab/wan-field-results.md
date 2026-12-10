# Fray bulk pacing on home internet

The 9 December 2026 field runs used 16 remote seats at 60 Hz, 1,000-byte
snapshots, 100-byte inputs and a 3,072-byte datagram queue. Each arm measured
10 seconds after a one-second warm-up. Four recipients in each bulk arm
received 128 ordered 1 KiB chunks each, using Fray's 96 KiB/s room budget.
Both arms ran with TCP upload traffic on the home uplink.

## Actual paths

**IPv4 CGNAT.** A macOS host on UK Virgin Media broadband used a public WAN
IPv4 address and a temporary UDP 47800 forward at its home router. All 16
probes ran on an ARM64 Android 17 handset, explicitly bound to the giffgaff
LTE internet network. The carrier-facing interface had a private `10/8`
IPv4 address. A preflight UDP exchange reached the home host from a different
public IPv4 address registered to O2, AS35228. The Wi-Fi default stayed up
while the probe sockets were bound to LTE. Fray reported IPv4 UDP at both
ends for every seat. Gameplay went directly to the home router and host.

The home host sent the competing TCP upload to a separate controlled internet
receiver over IPv4. An idle SSH upload delivered 14,942,208 bytes in 9.026 s
(13.24 Mbit/s including connection and drain). Each measured arm targeted
3.5 Mbit/s for 28 seconds. The receiver counted the run's bytes and the load
covered the entire Fray measurement. The target leaves headroom for the
7.68 Mbit/s snapshot payload, about 0.79 Mbit/s bulk and the wire overhead.

**Native IPv6.** The available home LAN had no global IPv6 address or native
default route on its macOS or Linux hosts. A controlled off-site Linux
machine completed a public HTTPS request over its IPv6 route. The WAN run
still needs a residential uplink with a routed prefix and inbound UDP.
The [two-seat preflight](README.md#native-ipv6-preflight) checks the path
before starting the measured arms. The local IPv6 loopback control exercised
the measurement tool.

A follow-up on the home Mac's active Wi-Fi interface found only a link-local
IPv6 address and no IPv6 default router on that interface. For the off-site
client, a Linux x86-64 release build of
`f96d0bf5116574de20d2a8bd23c5e2d72ad8ebf1` passed the two-seat preflight on
`::1`. Both seats received 300 snapshots, and the host received 300 inputs
per seat. Both off-site hosts had global IPv6 routes. The cross-host Fray
attempts failed to join, and a separate UDP echo test received no datagrams
in either direction on temporary ports. The residential run remains pending.
The Linux build used the following command on macOS.

```sh
cargo zigbuild --locked --release -p fray-netlab --target x86_64-unknown-linux-gnu
```

## Commands

Build the host and run the [Netlab host, client and checker commands](README.md#mixed-traffic-across-machines).
Use `--arg family ipv4` in the checker. For the paired measurement, append
`--clock-group home-mac` to both host arms and `--clock-group lte-pixel` to all
client processes in both arms.

For an Android ARM64 probe, use the installed NDK LLVM tools and the Rust
`aarch64-linux-android` target. With `NDK_BIN` set to the NDK's `bin` directory,
build this binary and copy it to a scratch directory on the USB-connected
handset.

```sh
CC_aarch64_linux_android="$NDK_BIN/aarch64-linux-android24-clang" \
AR_aarch64_linux_android="$NDK_BIN/llvm-ar" \
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK_BIN/aarch64-linux-android24-clang" \
  cargo build --release --locked -p fray-netlab --target aarch64-linux-android

PHONE_DIR=/data/local/tmp/fray-netlab-field
adb -d shell mkdir "$PHONE_DIR"
adb -d push target/aarch64-linux-android/release/fray-netlab "$PHONE_DIR/"
adb -d shell chmod 700 "$PHONE_DIR/fray-netlab"
```

On Android use the client loop in the README with `NETLAB=./fray-netlab`
from that directory. Set `TMPDIR` there and choose the LTE route before
starting the probes. The field run looked up the Android Internet mobile
network's `handle{...}` and interface in `adb -d shell dumpsys connectivity`,
then checked the interface with `adb -d shell ip -4 addr show dev "$MODEM_IF"`.
This optional loader binds each probe process to that network before QUIC
opens its sockets. Set `FRAY_CELLULAR_HANDLE` to the current numeric handle
and `LD_PRELOAD` to the handset path of `cellular.so` for the probe command.

```sh
cat > cellular.c <<'C'
#include <android/multinetwork.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor)) static void bind_cellular(void) {
    const char *handle = getenv("FRAY_CELLULAR_HANDLE");
    if (handle == NULL || android_setprocnetwork(strtoull(handle, NULL, 10)) != 0) {
        perror("android_setprocnetwork");
        _exit(77);
    }
}
C
"$NDK_BIN/aarch64-linux-android24-clang" -shared -fPIC cellular.c -landroid -o cellular.so
adb -d push cellular.so "$PHONE_DIR/"
```

A phone with Wi-Fi temporarily disabled can use the same client commands
without the loader. Check that LTE is the default and that a preflight
datagram reaches the host under a translated public IPv4 source address.
Restore the test handset's network settings after the run.

The competing upload used an SSH account on the controlled off-site receiver
and counted the bytes received there. Run this from the home host in another
terminal. Start the Fray host a few seconds after the upload starts and
launch the clients immediately. Increase the upload duration if the join and
measurement would exceed it. For native IPv6, use an IPv6 address or a host
with an AAAA record for the SSH receiver, change `-4` to `-6` and choose the
rate from that uplink's own capacity measurement.

```sh
python3 - "$SSH_RECEIVER" 3.5 28 <<'PY'
import os
import subprocess
import sys
import time

receiver, rate, duration = sys.argv[1:]
block = os.urandom(4096)
interval = 8 * len(block) / (float(rate) * 1_000_000)
command = ["ssh", "-4", "-o", "BatchMode=yes", "-o", "Compression=no",
           receiver, "timeout 50 wc -c"]
with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as upload:
    started = next_send = time.monotonic()
    sent = 0
    while time.monotonic() - started < float(duration):
        upload.stdin.write(block)
        upload.stdin.flush()
        sent += len(block)
        next_send = max(next_send + interval, time.monotonic())
        time.sleep(max(0, next_send - time.monotonic()))
    elapsed = time.monotonic() - started
    upload.stdin.close()
    received = int(upload.stdout.readline())
    assert upload.wait() == 0 and received == sent
    print(f"{received} bytes in {elapsed:.3f}s at {8*received/elapsed/1e6:.3f} Mbit/s")
PY
```

## Initial IPv4 pairs

These pairs used the candidate WAN scheduler and independent echo bounds.
Delivery is the worst seat in each direction as a percentage of the larger
of the scheduled workload and the number of updates handed to Fray. Age and
completion values are intervals, with times measured at the game loops.

| Pair and order | Arm | Snapshot / input delivery | Worst p99 age | Ordered chunks | Last transfer | TCP upload |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1, control first | Control | 96.83% / 96.00% | 133.3–193.9 ms | 0 | — | 3.449 Mbit/s |
| 1, control first | Bulk | 99.67% / 100% | 107.7–165.1 ms | 512 | 6.387–6.444 s | 3.473 Mbit/s |
| 2, bulk first | Control | 98.50% / 98.83% | 127.2–186.4 ms | 0 | — | 3.496 Mbit/s |
| 2, bulk first | Bulk | 100% / 100% | 110.3–166.9 ms | 512 | 6.310–6.361 s | 3.473 Mbit/s |

Pair 1 failed the gameplay delivery floor in the control. Pair 2 met the
delivery and transfer requirements. Its possible p99 increase ranged from
−76.1 ms to +39.7 ms, leaving the 16.7 ms limit inconclusive. All transfers
went to the expected seats and no seat disconnected during measurement.

## Paired-clock IPv4 results

These two pairs used `1ebd9fe2b3b50cf44334c8e359987d0a68634c0b` and the
same physical machines, paths and upload target. Both pairs passed the
per-seat delivery, ordered transfer and snapshot-age gates.

| Pair and order | Arm | Snapshot / input delivery | Worst p99 age from echoes | Ordered chunks | Last transfer | TCP upload |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3, control first | Control | 100% / 99.00% | 108.8–164.2 ms | 0 | — | 3.500 Mbit/s |
| 3, control first | Bulk | 100% / 99.33% | 109.2–164.8 ms | 512 | 6.111–6.167 s | 3.496 Mbit/s |
| 4, bulk first | Control | 99.17% / 98.67% | 113.0–170.8 ms | 0 | — | 3.495 Mbit/s |
| 4, bulk first | Bulk | 100% / 98.83% | 113.1–166.6 ms | 512 | 5.990–6.041 s | 3.500 Mbit/s |

Using the paired monotonic anchors, the possible increase in the worst
player's p99 age was −8.357 to +8.412 ms in pair 3 and −9.930 to +6.548 ms
in pair 4. The UDP forward was removed after testing. There is no field
result for native IPv6 yet.

Recheck any pair using the [retained per-seat measurements](evidence/2026-12-09-ipv4.jsonl).
The evidence includes load timing relative to the start of each upload and
the address family seen by both ends. Use Bash or Zsh from the repository root.

```sh
PAIR=3
FAMILY=ipv4
EVIDENCE=crates/fray-netlab/evidence/2026-12-09-ipv4.jsonl
arm_report() {
  jq -c --argjson pair "$PAIR" --arg arm "$1" \
    "select(.pair == \$pair and .arm == \$arm and has(\"host\")) | $2" "$EVIDENCE"
}
jq -ne --arg family "$FAMILY" \
  --slurpfile control_host <(arm_report control '.host') \
  --slurpfile control_clients <(arm_report control '.clients[]') \
  --slurpfile bulk_host <(arm_report bulk '.host') \
  --slurpfile bulk_clients <(arm_report bulk '.clients[]') \
  -f .github/scripts/check-fray-wan.jq
```

## Tunnelled IPv6 over home broadband

Two pairs passed over WireGuard between a wired ARM64 Linux host on the same
Virgin Media home broadband and an off-site x86-64 Linux machine with all
16 client seats. Fray used IPv6 QUIC between the tunnel addresses. The
router carried WireGuard UDP over its public IPv4 uplink. The tunnel used
an MTU of 1,420 and a unique local `/128` per peer. On the router, a spare
UDP port forwarded to the home WireGuard socket with a 600-second lease.
The home firewall allowed the Fray UDP port only on the tunnel interface
from the off-site peer's `/128`. The native residential IPv6 run remains
pending.

The two-seat preflight delivered 300 snapshots to each client and the host
received 301 and 300 inputs. Tunnel counters advanced in both directions
during every arm. Three preflight tunnel pings took 48.4–54.5 ms. The
unpaced IPv4 SSH upload delivered 21,610,496 bytes in 7.014 s (24.65 Mbit/s).
The separate TCP upload targeted 3.5 Mbit/s for 33 seconds in each arm,
leaving headroom for gameplay, bulk and encapsulation. The off-site receiver
counted the bytes and saw the home public IPv4 as the upload source. Home
monotonic timestamps confirmed the upload covered the gameplay measurement
in each arm.

| Pair and order | Arm | Snapshot / input delivery | Worst p99 age from echoes | Ordered chunks | Last transfer | TCP upload |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1, control first | Control | 100% / 100% | 28.9–83.2 ms | 0 | — | 3.493 Mbit/s |
| 1, control first | Bulk | 99.83% / 100% | 27.2–81.4 ms | 512 | 5.781–5.834 s | 3.486 Mbit/s |
| 2, bulk first | Control | 100% / 100% | 33.2–83.5 ms | 0 | — | 3.499 Mbit/s |
| 2, bulk first | Bulk | 100% / 100% | 27.7–81.7 ms | 512 | 5.790–5.843 s | 3.498 Mbit/s |

All four transfers in each bulk arm completed in order. With paired
monotonic anchors, the possible increase in the worst player's p99 snapshot
age was −12.145 to +8.319 ms in pair 1 and −11.837 to +8.447 ms in pair 2.
Both upper bounds were within one 60 Hz tick (16.7 ms).

### Reproduce the tunnelled run

Both Linux builds used `f96d0bf5116574de20d2a8bd23c5e2d72ad8ebf1`. Build
natively on each machine with the [Netlab commands](README.md#mixed-traffic-across-machines)
or cross-build from macOS with the following targets.

```sh
cargo zigbuild --locked --release -p fray-netlab --target aarch64-unknown-linux-gnu
cargo zigbuild --locked --release -p fray-netlab --target x86_64-unknown-linux-gnu
```

Create a temporary WireGuard interface on each host. Use a private key file
readable only by its owner, the other host's public key, and two distinct
unique local IPv6 addresses. On each host, set `LOCAL_V6` and `PEER_V6` to the
respective addresses and `WG_PORT` to a spare local UDP port. Forward the
home WireGuard port on the home router and set `HOME_ENDPOINT` on the off-site
host to the router's public IPv4 and forwarded port. See the
[WireGuard quick start](https://www.wireguard.com/quickstart/).

```sh
sudo ip link add dev "$WG_IF" type wireguard
sudo wg set "$WG_IF" listen-port "$WG_PORT" private-key "$WG_PRIVATE_KEY_FILE" \
  peer "$PEER_PUBLIC_KEY" allowed-ips "$PEER_V6/128"
sudo ip link set dev "$WG_IF" mtu 1420 up
sudo ip -6 addr add "$LOCAL_V6/128" dev "$WG_IF"
sudo ip -6 route add "$PEER_V6/128" dev "$WG_IF" src "$LOCAL_V6"

# On the off-site host
sudo wg set "$WG_IF" peer "$PEER_PUBLIC_KEY" endpoint "$HOME_ENDPOINT" \
  persistent-keepalive 15
ip -6 route get "$PEER_V6"
ping -6 -I "$WG_IF" -c 3 "$PEER_V6"
sudo wg show "$WG_IF" transfer
```

On the home host, permit UDP to `NETLAB_PORT` from the remote tunnel
`/128` on this interface. Ensure the setup permits the preflight ICMPv6 echo
and its replies. Run the [two-seat checks](README.md#native-ipv6-preflight)
with the home tunnel address and test port. For the full
[host and client commands](README.md#mixed-traffic-across-machines), append
`--clock-group home-linux` to both host arms and `--clock-group offsite-linux`
to every client process. Use `ADDR="[$HOME_V6]:$NETLAB_PORT"` on the off-site
host.

For each arm, run the [IPv4 upload command](#commands) from the home host
with a 33-second duration. To run it from a controller with the SSH
credentials, add `-o "ProxyCommand=ssh -S none -o BatchMode=yes HOME_HOST -W %h:%p"`
to its SSH options, replacing `HOME_HOST` with the home host's SSH alias.
Use an IPv4 destination and confirm the receiver sees the home public IPv4
in `SSH_CONNECTION`. Run the control first in one pair and bulk first in
the other. Remove the temporary firewall rule, router forward, WireGuard
interfaces and peer key files afterwards. The field run verified their removal.

To check the [retained tunnel measurements](evidence/2026-12-09-ipv6-tunnel.jsonl),
use the checker command above with `PAIR=1` or `PAIR=2`, `FAMILY=ipv6`, and
`EVIDENCE=crates/fray-netlab/evidence/2026-12-09-ipv6-tunnel.jsonl`.

## Direct room-code joins with Spry

On 10 December 2026, a home Mac on Virgin Media broadband hosted
Netlab for clients on a USB-controlled Pixel bound to giffgaff LTE.
The client interface had a carrier-assigned private IPv4 address.
Both ends used one owner-operated Spry UDP endpoint for STUN and
the stock Nostr signalling list. Netlab disabled automatic UPnP and
LAN beacons, and the router reported zero UDP mappings.

The first two-seat preflight admitted one seat. The other found the
room but timed out connecting over UDP. A fresh two-seat room, with
client starts staggered by 1.35 seconds, delivered all 300 offered
snapshots and inputs for both seats. Both ends reported IPv4 UDP.

### Workload and reproduction

The full WAN arms used 16 seats on the same Pixel, 60 Hz, 1,000-byte
snapshots, 100-byte inputs, ten seconds of measurement and the existing
one-second warm-up. Each bulk arm requested four 128 KiB ordered
transfers at a 96 KiB/s room budget. The competing TCP stream crossed
the home uplink to a controlled off-site SSH receiver, which counted the
bytes. A short unpaced sample over that path delivered 8.24 Mbit/s.
The paced trials targeted 3.5 or 5.9 Mbit/s in both arms of each pair.

The field binaries used Fray revision `5305ff4` with the Netlab room-code
options published with this report. Build the home binary from the
checkout containing this report.

```sh
cargo build --release --locked -p fray-netlab
```

Use the [room-code commands](README.md#room-code-joins-with-a-chosen-stun-server),
[Android build and LTE process binding](#commands), and the
[competing upload procedure](README.md#competing-upload). If more than
one device is attached, use `adb -s "$PHONE_SERIAL"` in place of `adb -d`.
Use `--clock-group home-mac` on the host and
`--clock-group lte-pixel` on each client. In the bulk arm, add
`--bulk-kib 96 --transfer-clients 4` to the host command and
`--bulk-kib 96` to each client command. Start the upload before opening
the room. Stagger client starts by 1.15 seconds for pairs 1–3. For the
retry arms, use a 0.7-second stagger and retry once when a probe exits
with a connection failure at `Connecting`.

The off-site Linux preflight used one LTE seat and one off-site seat,
with the same STUN and relay configuration and no competing upload.
Neither seat joined in the ephemeral-port run. With
`wan-host --port 47800` and no router forward, the LTE seat joined both
times and the Linux seat failed to connect.

### Results

Two of the ten LTE-only arms with an ephemeral host port reached all
16 seats, both controls. In the other arms the client received a
rendezvous answer but failed to establish UDP connectivity, sometimes
after a retry. These failures happened during setup, before the
scheduled bulk transfer.

The fixed, unforwarded port admitted all 16 seats in one bulk arm.
All four transfers completed in order and the last finished between
5.976 and 6.035 seconds after transfer scheduling began. The first
fixed-port control stopped at 14 seats. A later control reached all
16 seats, but the worst seat received only 568 of 600 offered
snapshots. The checker rejected the pair at the 98% delivery gate,
so the one-tick bulk latency gate remains unverified for this route.
The final control used a fresh SSH connection and checked that the
receiver saw the home router's public address. Both fixed-port arms
targeted 3.5 Mbit/s, with the measured rates shown below.

| Pair and arm | Host port | Worst snapshot / input delivery | Worst p99 snapshot age | Ordered chunks | Measured upload |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 control | Ephemeral | 97.17% / 99.17% | 143.3–198.7 ms | 0 | 3.48 Mbit/s |
| 5 control | Ephemeral | 100.00% / 99.83% | 34.8–90.1 ms | 0 | 5.88 Mbit/s |
| 6 bulk | Fixed, unforwarded | 99.83% / 100.00% | 51.7–108.5 ms | 512 | 3.49 Mbit/s |
| 6 control, later retry | Fixed, unforwarded | 94.67% / 98.84% | 108.4–165.4 ms | 0 | 3.22 Mbit/s |

The [anonymised per-seat evidence](evidence/2026-12-10-spry-room-code.jsonl)
also retains the unsuccessful WAN attempts. To reproduce the check for
pair 6, use the `jq` checker command in
[Paired-clock IPv4 results](#paired-clock-ipv4-results) with the evidence
file above, `PAIR=6` and `FAMILY=ipv4`. The replay selects the measured
arms and skips setup failures. Native residential IPv6 remains pending.

## Join timing and public IPv4 candidates

On 10 December 2026, Netlab ran through the same home broadband router
with one owner-operated Spry observer and stock Nostr signalling. The router
reported zero UDP mappings before and after. Clients ran either on the
giffgaff LTE handset, bound per process with Wi-Fi enabled, or on an
off-site Linux host with public IPv4 and IPv6. The home host had no native
IPv6 route. No bulk transfers or competing upload were scheduled.

### A public client lost its IPv4 punch target

The tracing-only revision `467cccf` admitted no seats in ten attempts
from the Linux host. Rendezvous completed. The Linux offer contained an
IPv4 candidate labelled LAN and a global IPv6 candidate. The home host
skipped the LAN-labelled public IPv4 address and could not send to the IPv6
target. Its trace showed zero submitted punches, and its QUIC endpoint
reported no incoming connection.

A separate IPv4 STUN Binding request from Linux showed the local socket
and the address Spry reported had identical public addresses and ports.
Fray's address deduplication kept the LAN-labelled copy of such a socket
and discarded the STUN-labelled copy. Revision `a96fd8c` keeps the
STUN-labelled candidate in this case, so the remote host can punch to it.
The same Linux client reached gameplay in all ten repeats over direct IPv4
QUIC, across both port choices.

### Repeated room joins

| Client | Seats | Host port | Gameplay rooms before fix | Gameplay rooms after fix |
| --- | ---: | --- | ---: | ---: |
| Public Linux | 1 | Ephemeral | 0/3 | 3/3 |
| Public Linux | 1 | Fixed, unforwarded | 0/3 | 3/3 |
| Public Linux | 16 | Ephemeral | 0/2 | 2/2 |
| Public Linux | 16 | Fixed, unforwarded | 0/2 | 2/2 |
| giffgaff LTE | 1 | Ephemeral | 2/3 | — |
| giffgaff LTE | 1 | Fixed, unforwarded | 2/2 | 1/1 |
| giffgaff LTE | 16 | Ephemeral | — | 0/2 |
| giffgaff LTE | 16 | Fixed, unforwarded | — | 0/2 |

Every seat in the four completed 16-seat Linux rooms received all 300
snapshots in the five-second measurement window at 60 Hz. The patched
single-seat Linux probes reached the first snapshot in 1.33–1.52 seconds.
The client-side p95 across the 32 seats tested per
port choice was approximately 11.8 seconds in both 16-seat conditions.
Netlab waits for every seat before it sends the first snapshot. At the
0.7-second stagger, the first probe starts about 10.5 seconds before
the last, so this duration includes the wait for the other players.

The four LTE 16-seat runs admitted 15 and 14 seats on ephemeral ports
and 14 and 13 seats on the fixed port. All 64 client processes received
answers and the host reported no offer rate limiting. Eight clients timed
out at `Connecting` after submitting punches and starting QUIC dials.
None of the four rooms started gameplay. Locating where the datagrams
stopped requires packet captures from both endpoints. The handset briefly
disconnected from USB during setup for a single-seat fixed-port arm, which
was repeated after reconnection.

### Reproduction

Build both revisions with `cargo build --release --locked -p fray-netlab`
on the host and Linux client, and use the [Android NDK and cellular binding
commands](#commands) for the handset. Configure `STUN` with the same
operator-selected UDP `HOST:PORT` on both machines. Start a new host
for each run and alternate port choices. Use `PORT=0` or an unforwarded
fixed port such as `47800`, and `SEATS=1` or `16`.

```sh
"$NETLAB" wan-host --stun "$STUN" --port "$PORT" --clients "$SEATS" \
  --seconds 5 --join-trace true > host.json 2> host.err
```

Read `ROOM_CODE` privately from the host's stderr. Run one process per seat
on the client, starting them 0.7 seconds apart with no retries.

```sh
for seat in $(seq "$SEATS"); do
  "$NETLAB" wan-probe --room-code "$ROOM_CODE" --stun "$STUN" \
    --seconds 5 --join-trace true > "client-$seat.json" 2> "client-$seat.err" &
  sleep 0.7
done
wait
```

Count `stage=admitted` and `stage=first_snapshot` separately. The
[retained trace records](evidence/2026-12-10-join-trace.jsonl) include
both failures and successful joins. They contain process-relative timings
and seat numbers. Keep the normal stderr and report JSON private as they
can contain temporary credentials or ephemeral keys.

## giffgaff CGNAT with a forwarded home port

Netlab repeated the room-code workload on Virgin Media home broadband and
the giffgaff LTE handset with the same Spry observer and Nostr relays. The
probe processes were bound to cellular with Wi-Fi enabled. The modem held
a private IPv4 address and the home host received QUIC Initial packets
from a translated public IPv4 address. The capture build traced sends
and receives on both Fray sockets before QUIC processed the packets.
The retained results contain per-seat counters and address comparisons.
The performance runs used the unmodified `0a84400` tree.

| Home port | Router forward | 16-player rooms started | Seats admitted per run |
| --- | --- | ---: | --- |
| Ephemeral | Off | 0/2 | 15, 5 |
| Fixed UDP 47800 | Off | 0/2 | 15, 12 |
| Fixed UDP 47800 | On | 2/2 | 16, 16 |

Without a forward, the home socket received at least one QUIC Initial
from 52 of the 64 seats. Of these, 48 had the same public source IP as
Spry observed and a different source port. Of the 17 failed joins,
12 sent Initials that never reached the host. The other five reached
the host. For four of those, the host submitted Initial replies and the
handset received none. The fifth had no Initial reply in the host trace.
The translated port could depend on the destination, and some packets
never reached the receiving Fray socket.
[Per-seat socket observations](evidence/2026-12-10-cgnat-sockets.jsonl).

The router forwarded UDP 47800 to the Fray host for the two successful
preflights. All seats connected by direct IPv4 QUIC and received the first
snapshot. One handset probe had no IPv4 STUN candidate and still joined.
This setup gives the handset a stable public destination while retaining
Nostr for room discovery. It needs a home router with a reachable public
IPv4 address and permission to forward UDP on the host's behalf.

### Gameplay with competing upload

Each arm offered 600 snapshots and inputs per seat at 60 Hz. The off-site
SSH receiver counted 3.496–3.500 Mbit/s from the home uplink during the
arms. Monotonic timestamps confirm coverage of every completed gameplay
window. The delivery floor applies to each seat against the larger of
the scheduled updates and the submitted updates.

| Pair and order | Control minimum snapshots / inputs | Bulk minimum snapshots / inputs | Ordered transfers | Worst-player p99 increase | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| 1, control first | 598 / 597 | — | — | — | Bulk setup failed |
| 2, bulk first | 600 / 598 | 600 / 598 | 4/4 | −9.636 to +8.848 ms | Pass |
| 3, control first | 600 / 598 | 583 / 590 | 4/4 | — | Below delivery floor |
| 4, bulk first | 600 / 594 | 600 / 598 | 4/4 | −15.756 to +2.635 ms | Pass |
| 5, control first | 558 / 575 | 572 / 592 | 4/4 | — | Below delivery floor |
| 6, control first | 391 / 590 | 600 / 599 | 4/4 | — | Below delivery floor |

In pair 1, three processes failed to bind to the cellular network and
13 reached `FindingHost` without a room answer. The host received zero
offers in that arm. The checker rejected pair 3 for snapshot delivery.
In pair 5 the host handed Fray as few as 563 snapshots per seat in the
control and 581 in the bulk arm, below the 600 scheduled in each arm.
For pair 6, `caffeinate -i` held a host idle-sleep assertion while both
arms ran. The control still submitted only 426 snapshots per seat.
Two of six pairs passed all gates, both with the bulk arm first.
The [per-seat gameplay reports](evidence/2026-12-10-cgnat-forwarded.jsonl)
retain all attempts and use seat numbers in place of ephemeral keys.
The home Macs and the wired home Linux host still had no native IPv6
route during the follow-up check.

### Repeat the forwarded test

Use the same room-code commands as above, with `PORT=47800`, `SEATS=16`
and `--seconds 10` on both ends. On a router you control, forward external
UDP 47800 to the home host's IPv4 address and the same port. Verify the
short lease, the mapping and a direct IPv4 preflight from the cellular
client. On a router that supports UPnP, the matching commands are below.
Use `HOST_LAN_IP` for the private IPv4 address of the Fray host. Check for
an existing mapping before adding or later removing your test mapping.

```sh
upnpc -l
upnpc -a "$HOST_LAN_IP" 47800 47800 UDP 300
upnpc -l
# After testing, remove the lease you created and verify removal.
upnpc -d 47800 UDP
upnpc -l
```

Start the [receiver-counted TCP upload](#commands) from the home machine
at 3.5 Mbit/s for 33 seconds. Start the room immediately, then launch the
cellular clients 0.7 seconds apart. Use the same upload in both arms.
For the bulk arm add `--transfer-clients 4 --bulk-kib 96` on the host
and `--bulk-kib 96` on every client. Pass `--clock-group cgnat-home` on
the host and `--clock-group cgnat-pixel` on all clients, reusing those
labels across both arms of a pair. Check that the upload covers the entire
gameplay window from the host monotonic clock and that both ends report
IPv4 for every seat. Repeat in reverse order. Remove the temporary UDP
forward when finished.

To replay a measured pair, use the checker command in
[Paired-clock IPv4 results](#paired-clock-ipv4-results) with `PAIR=2` or
`PAIR=4`, `FAMILY=ipv4` and
`EVIDENCE=crates/fray-netlab/evidence/2026-12-10-cgnat-forwarded.jsonl`.

## Wired Linux follow-up

The macOS control in pair 6 submitted 426 of the 600 scheduled snapshots
per player. On 10 December, the test moved to an ARM64 Linux machine
connected by Ethernet to the same Virgin Media router. It used the same
scheduler, workload, giffgaff LTE handset, Spry observer and Nostr relays.
All 16 players ran on that handset. Fray reported direct IPv4 at both ends.
The competing TCP stream reached the same off-site receiver through an SSH
proxy on the wired host.

### Results

All 16 seats joined in each of the ten measured arms. The host handed
Fray 600 or 601 snapshots per seat in every arm. Each bulk arm delivered
512 ordered chunks across all four transfers. The off-site receiver
measured 3.495–3.500 Mbit/s in pairs 1–3 and 1.999–2.000 Mbit/s in pairs
4–5. The upload was active throughout every measured window.

| Pair and order | Upload target | Control minimum snapshots / inputs | Bulk minimum snapshots / inputs | Ordered transfers | Worst-player p99 increase | Result |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1, control first | 3.5 Mbit/s | 600 / 599 | 596 / 599 | 4/4 | +75.912 to +96.087 ms | Above one tick |
| 2, bulk first | 3.5 Mbit/s | 600 / 600 | 600 / 600 | 4/4 | −14.862 to +4.955 ms | Pass |
| 3, control first | 3.5 Mbit/s | 585 / 590 | 601 / 600 | 4/4 | — | Below delivery floor |
| 4, bulk first | 2.0 Mbit/s | 601 / 600 | 601 / 600 | 4/4 | −62.045 to −43.360 ms | Pass |
| 5, control first | 2.0 Mbit/s | 589 / 592 | 600 / 599 | 4/4 | −83.770 to −65.296 ms | Pass |

At 3.5 Mbit/s, pair 1 exceeded the p99 limit even at the lower bound
and pair 3 fell below 98% snapshot delivery in the gameplay-only arm.
At 2.0 Mbit/s, both run orders passed. The lowest per-seat delivery
was 98.17% for snapshots and 98.67% for inputs. The last transfer in
both 2.0 Mbit/s bulk arms finished within 5.87 seconds of the start of
bulk sending. The size and direction of the p99 difference varied across
the pairs at 3.5 Mbit/s. The cause of the latency swings remains open.
[Sanitised per-seat reports](evidence/2026-12-10-cgnat-wired.jsonl).

### Reproduce the wired test

Build the host from `794197e` with the command below. Follow the
[forwarded workload](#repeat-the-forwarded-test) using `--clock-group wired-home`
and `--clock-group lte-pixel`. The test used a five-minute UDP 47800 router
lease and a temporary Linux inbound rule scoped to the source IPv4 address
seen in a handset preflight datagram. Remove both after testing.

```sh
cargo zigbuild --release --locked -p fray-netlab --target aarch64-unknown-linux-gnu
```

Use the [receiver-counted upload](#commands) over IPv4 for 34 seconds per arm
with a target of 3.5 or 2.0 Mbit/s.
If driving the upload from a controller, use the
[wired-host SSH proxy procedure](#reproduce-the-tunnelled-run). Sample the
Linux monotonic clock after the first write and again while writes continue.
Compare the samples against the lower bound of the host's clock anchor plus
the one-second warm-up and the upper bound plus the warm-up and ten-second
measurement. Keep the rate fixed within each pair and repeat in reverse order.

Replay pairs `1` through `5` with the [paired checker](#paired-clock-ipv4-results),
`FAMILY=ipv4` and
`EVIDENCE=crates/fray-netlab/evidence/2026-12-10-cgnat-wired.jsonl`.

### Native IPv6 preflight

The wired host had a link-local IPv6 address and no global address or
IPv6 default route. Its kernel was configured to ignore router
advertisements. A link-layer capture saw three router solicitations go
out on Ethernet and zero advertisements come back. Neither home Mac had
an IPv6 default route. To run the native IPv6 test, use a residential
connection with a global prefix and verify inbound UDP with the
[two-seat preflight](README.md#native-ipv6-preflight).

## Direct IPv4 with time-series samples

On 10 December 2026, both ends ran Netlab's WAN sampling build at
`b948d97e77ccdba1cdc8ad81fb6ce0b87b07b500`. The wired ARM64 Linux host used
Virgin Media broadband and a temporary UDP 47800 forward. All 16 Android
probes ran on one handset, bound to giffgaff LTE with Wi-Fi enabled. A UDP
preflight confirmed a private `10/8` modem address and a distinct public IPv4
source at the host. Two direct Fray seats each received all 300 preflight
snapshots. The measured arms used a direct address and temporary token, with
IPv4 confirmed in every host and client report.

| Pair and order | Measured upload, control / bulk | Control minimum snapshots / inputs | Bulk minimum snapshots / inputs | Ordered transfers | Worst-player p99 increase | Result |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1, control first | 3.464 / 3.495 Mbit/s | 601 / 599 | 600 / 600 | 4/4 | −46.925 to −24.916 ms | Pass |
| 2, bulk first | 3.497 / 3.496 Mbit/s | 588 / 592 | 600 / 599 | 4/4 | −93.498 to −72.318 ms | Pass |
| 3, control first | 3.456 / 3.450 Mbit/s | 600 / 600 | 600 / 600 | 4/4 | −47.244 to −21.666 ms | Pass |
| 4, bulk first | 3.484 / 3.449 Mbit/s | 600 / 599 | 600 / 599 | 4/4 | +28.766 to +53.820 ms | Above one tick |

All 16 transfers completed in order, each within 5.90 seconds. The three
passing pairs included both run orders. The fourth pair reproduced an
increase greater than one tick even though it passed delivery and finished
every transfer. At the 99th percentile across sampled host QUIC links in
that pair, smoothed RTT was 85.4 ms in the control and 99.1 ms in the bulk arm.
The seat with the highest snapshot-age upper bound was outside the four
transfer recipients. The separately sampled upload TCP RTT ranged from
53.6–66.0 ms in the control and 56.6–65.5 ms in the bulk arm. There were zero
host datagram send overflows and zero additional bytes retransmitted on the
upload socket during either measurement window. TCP to the off-site receiver
and QUIC to a cellular handset take different paths beyond the shared home
uplink. These measurements leave the source of the QUIC spike open.

In pair 2's gameplay-only arm, the worst player received exactly 98% of
offered snapshots, and the worst p99 age was between 150.0 and 199.7 ms.
The two seats with 588 snapshots each recorded four host datagram send
overflows over the connection. All seats had 600 snapshots submitted during
that arm. These counters include warm-up and can establish drop activity on
the connection. The time-series queue gauge can miss peaks between samples.

See the [sanitised per-seat and reference reports](evidence/2026-12-10-cgnat-rtt.jsonl).
Replay pairs 1 through 4 with the [paired checker](#paired-clock-ipv4-results),
`FAMILY=ipv4` and
`EVIDENCE=crates/fray-netlab/evidence/2026-12-10-cgnat-rtt.jsonl`.

Use the [address-and-token WAN commands](README.md#mixed-traffic-across-machines)
and [forwarded setup](#repeat-the-forwarded-test), with `--clock-group wired-home`
on the host and `--clock-group lte-pixel` on the clients. Use 10-second arms
and a 0.25-second interval between client launches. Keep the host and client
bulk arguments at `--bulk-kib 96`, with `--transfer-clients 4` on the host in
the bulk arm. The separate TCP upload targeted 3.5 Mbit/s for 34 seconds per
arm. The off-site receiver confirmed the transferred bytes and the home
public source, and monotonic-clock bounds confirmed upload coverage throughout
each measurement window. The same receiver also ran the SSH echo below. The
test removed the router lease and scoped Linux firewall rule after each batch.
An SSH echo readiness timeout delayed the start of pair 4. Both measured
arms of that pair ran after a new preflight.

### Measuring the wired reference

Run a small echo over a separate SSH connection to the same off-site
receiver while Netlab and the paced upload are running. Start it a few
seconds before the competing upload. Use the wired home host so the echo
timestamps share the monotonic clock used by the host's `--clock-group`.
The echo measures round-trip time including SSH and both systems' scheduling.
Its traffic does not traverse the cellular network. The reference can show
whether latency rises on the wired path at the same time, but its TCP
packets may queue differently from Fray's UDP packets.

For the measured runs, both the echo and upload used separate SSH connections
from the controller through the wired Linux host as an SSH proxy. The echo
samples also include delay on the controller leg. A separate SSH channel
bounded the controller clock against Linux before and after each arm. Each
`reference.samples` row contains estimated transmit time on the host's
elapsed clock and echo RTT, both in microseconds. `reference.clock_error_us`
gives the alignment uncertainty. Read TCP statistics on Linux as shown below
to examine the home-to-receiver connection directly.

```sh
python3 - "$SSH_RECEIVER" <<'PY' > wired-reference.jsonl
import json
import select
import shlex
import subprocess
import sys
import time

echo = 'import sys\nfor _ in sys.stdin: print("echo", flush=True)'
command = ["ssh", "-4", "-S", "none", "-o", "BatchMode=yes", sys.argv[1],
           shlex.join(["python3", "-c", echo])]
with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
    def sample(timeout):
        began = time.monotonic_ns() // 1000
        peer.stdin.write(b"tick\n")
        peer.stdin.flush()
        if not select.select([peer.stdout], [], [], timeout)[0]:
            raise TimeoutError("wired reference did not reply")
        if peer.stdout.readline() != b"echo\n":
            raise RuntimeError("wired reference closed")
        return began, time.monotonic_ns() // 1000 - began

    sample(10)  # Wait for SSH setup before recording.
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        sent, rtt = sample(3)
        print(json.dumps({"sent_monotonic_us": sent, "rtt_us": rtt}), flush=True)
        time.sleep(max(0, (sent + 100_000 - time.monotonic_ns() // 1000) / 1e6))
    peer.stdin.close()
    assert peer.wait(timeout=5) == 0
PY
```

For each sample, subtract the host report's `clock_anchor.upper_us` and
`clock_anchor.lower_us` from `sent_monotonic_us` to bound the sample's time
relative to the start of the Fray run. Use 1–11 seconds of the host's run
clock for the gameplay window. Compare with the 250 ms link samples on the
host, and use the client clock anchors and echo offset bounds for the
handset. Check the gameplay-only arm even if every bulk transfer succeeds.

For a measurement taken directly on Linux, sample the competing upload
socket's TCP statistics. Use the actual receiver IPv4 address and port.

```sh
ss -4 -nti "dst $SSH_RECEIVER_IPV4 and dport = :22"
```

Repeat every 100 ms while the upload is active. Record the process's Linux
monotonic time immediately before and after each read. When the upload and
echo share the receiver, follow the connection whose `bytes_sent` counter
advances at the upload rate. Save its `rtt` in microseconds and cumulative
`bytes_sent` and `bytes_retrans` counters. The field evidence records each
`upload.tcp_samples` row as midpoint on the host's elapsed clock, timing
uncertainty in microseconds, smoothed RTT in microseconds, sent bytes, and
retransmitted bytes. These samples describe the loaded TCP connection.

### Native IPv6 recheck

The wired home host still had only link-local IPv6 and no IPv6 default
route. After three Router Solicitations on Ethernet, a capture saw zero
Router Advertisements. The home Mac's Wi-Fi also had no global IPv6 address.
The off-site receiver had a global IPv6 address and IPv6 default route.
The residential run needs a home uplink with a routed IPv6 prefix and the
two-seat inbound UDP preflight above.

## Snapshot timing against a second QUIC route

See the [IPv4 packet timing follow-up](evidence/2026-12-10-cgnat-packet-timing.md)
for timing at the home and off-site Linux network interfaces.

On 10 December 2026, the wired Linux host, giffgaff LTE Pixel and off-site
x86-64 Linux machine ran Netlab at `3494bf12e5761d07c04d8036de267f10cc773d46`.
The Pixel used a per-process cellular bind with Wi-Fi enabled. UDP preflights
confirmed its private carrier address and public translation, and a separate
public source for the off-site Linux client. The off-site machine also counted
the bytes received by the competing TCP upload. Every gameplay connection
used direct IPv4 through the temporary UDP 47800 forward.

Each pair used 16 seats, 60 Hz, a one-second warm-up and a ten-second
measurement window. Pairs 1 and 2 ran all seats on the Pixel. Pairs 3 and 4
ran 15 seats on the Pixel and one gameplay-only seat on the off-site machine.
The bulk arm still sent four ordered 128 KiB transfers to the first four
LTE seats at 96 KiB/s total. The upload covered the entire gameplay window
in each arm. The router leases and source-scoped firewall rules were
removed after the runs.

| Pair and order | Route split | Upload control / bulk, Mbit/s | Control minimum snapshots / inputs | Bulk minimum snapshots / inputs | Worst-player p99 increase | Verifier |
| --- | --- | --- | --- | --- | --- | --- |
| 1, control first | 16 LTE | 3.499 / 3.497 | 584 / 599 | 601 / 599 | — | Delivery floor missed in control |
| 2, bulk first | 16 LTE | 3.479 / 3.481 | 589 / 590 | 600 / 600 | −58.493 to −38.558 ms | Pass |
| 3, control first | 15 LTE + 1 wired | 3.480 / 3.491 | 598 / 600 | 600 / 600 | −72.366 to −48.429 ms | Pass |
| 4, bulk first | 15 LTE + 1 wired | 3.484 / 3.492 | 589 / 592 | 601 / 600 | −117.513 to −56.806 ms | Pass |

All 16 transfers arrived in order within 5.94 seconds. The worst seat in
pair 1 received 97.3% of scheduled snapshots in the gameplay-only arm.
In the eight arms, the longest gap between host submissions during the
measurement window was 18.706 ms and the longest delay from the host loop
timestamp to submission was 0.796 ms.

- In pair 3's gameplay-only arm, at host elapsed time 9.700 seconds, the
  median across LTE seats that received that tick rose by 100.240 ms and
  the wired seat rose by 72.944 ms. For each seat, the rise is the time
  from host submission to client poll relative to that seat's median over
  the first second of measurement. Subtracting this median cancels the
  seat's constant clock offset. The same host tick slowed on two routes,
  so the Pixel alone cannot explain this event.
- In pair 4's gameplay-only arm, one LTE seat went 240.645 ms between
  fresh snapshots 249 and 262. The wired seat received every snapshot in
  that range with a largest gap of 24.589 ms. The LTE connection counted
  four host datagram queue overflows during the connection. The counters
  cannot assign those overflows to individual snapshots.

The traces bound delays before host submission and show where each
client observed a gap. The interval after submission includes QUIC,
kernel and network queues and client polling. The earlier bulk-arm
latency failure at the same upload rate remains in the record. The
home uplink still has no native IPv6 default route.

Use the [direct IPv4 setup](#direct-ipv4-with-time-series-samples), with the
same workload and upload, to reproduce the arms. For split runs, launch 15
LTE seats and start the wired client about five seconds after launching
the first LTE seat. Give it `--clock-group wired-offsite` and confirm in the
reports that the four recipients are on LTE. The
[compressed snapshot traces](evidence/2026-12-10-cgnat-snapshot-timing.jsonl.gz)
use seat labels in place of client keys. In Bash, unpack them and run the
[paired checker](#paired-clock-ipv4-results) with the resulting `EVIDENCE`
path, `FAMILY=ipv4` and `PAIR=1` through `4`. Expect exits 5, 0, 0 and 0.

## Competing upload with fixed gameplay traffic

On 10 December 2026, the same three Netlab binaries, wired home host and
direct IPv4 routes ran 15 LTE seats and one off-site wired seat. Every arm
used 16 seats at 60 Hz for ten seconds, with a one-second warm-up and no
Fray bulk transfers. The only scheduled workload difference was an added
TCP upload. Arms without the added upload still carried gameplay and any
ambient traffic. The off-site receiver confirmed the uploaded bytes and
the upload covered each loaded gameplay window.

The added TCP upload measured 3.497–3.500 Mbit/s. Samples of the wired
host's Ethernet transmit counters measured 8.088–8.387 Mbit/s without
it and 12.153–12.189 Mbit/s with it. The sampled counter differences
showed zero Linux interface transmit drops and errors in every arm.

| Pair and order | No added upload, minimum snapshots / inputs | Added upload, minimum snapshots / inputs | LTE worst-seat p99 age change | Wired p99 age change |
| --- | --- | --- | --- | --- |
| 1, no upload first | 586 / 600 | 601 / 600 | −91.145 to −69.546 ms | −8.827 to +12.769 ms |
| 2, upload first | 600 / 600 | 545 / 600 | +107.481 to +127.136 ms | −0.456 to +19.192 ms |
| 3, no upload first | 324 / 599 | 600 / 600 | −156.898 to −135.366 ms | −8.156 to +13.376 ms |
| 4, upload first | Disconnected before measurement | 600 / 600 | — | — |

The delivery floor was missed without the added upload in pairs 1 and 3
and with it in pair 2. The wired seat received every submitted snapshot
in those three arms. In pair 3 without the added upload, the worst
LTE seat received 324 of 600 snapshots and its host link counted 211
datagram send overflows over the connection. The pattern shows that the
added upload was unnecessary for the LTE stalls observed here. The LTE
age change also went in opposite directions between pairs. Each wired
interval spans zero.

Use the [fixed-gameplay traces](evidence/2026-12-10-cgnat-upload-isolation.jsonl.gz)
to replay the comparison. The records use `idle` for no added upload and
`upload` for the extra stream. Within each client clock group, subtract
the maximum idle p99 age from the maximum upload p99 age using the paired
host and client monotonic anchors and the 200 ppm drift allowance from the
[WAN checker](../../.github/scripts/check-fray-wan.jq). Intersect that
interval with the difference bounded by the two arms' echo clock
estimates. Pair 4 has one measured arm, so it is excluded from the
paired age comparison.

## One LTE seat with 15 wired seats

The 15-seat LTE setup sent about 7.2 Mbit/s of snapshot payload to one
handset. To reduce the concentration of clients on that path, two
more IPv4 pairs placed one seat on LTE and 15 on the off-site wired
machine. The host still sent 16 seats gameplay at 60 Hz under a
receiver-counted 3.498–3.500 Mbit/s upload. Each bulk arm included the LTE
seat and three wired recipients, at the same 96 KiB/s room budget.
The LTE seat joined first, with wired clients starting four seconds
later at quarter-second intervals. The temporary router forward and
host firewall rules were removed.

| Pair and order | Control minimum snapshots / inputs | Bulk minimum snapshots / inputs | Worst-player p99 age increase | Verifier |
| --- | --- | --- | --- | --- |
| 1, control first | 600 / 600 | 600 / 600 | +19.669 to +41.682 ms | Above one tick |
| 2, bulk first | 600 / 599 | 601 / 600 | −11.238 to +11.610 ms | Pass |

All eight transfers arrived in order within 5.861 seconds. The LTE seat
received all scheduled snapshots and its full transfer in each bulk arm.
Pair 1's highest p99 age bound in the bulk arm was on a wired seat
outside the transfer recipients. The one-tick miss therefore reproduced
with one client on the handset and successful delivery throughout the
room. These runs leave the source of that latency rise open.

Use the [split-room traces](evidence/2026-12-10-cgnat-one-lte-seat.jsonl.gz)
with the same [paired verifier](#paired-clock-ipv4-results) and
`FAMILY=ipv4` after decompressing to the `EVIDENCE` path. Pairs 1 and 2
return exits 1 and 0 respectively. Native residential IPv6 qualification
still requires a routed home IPv6 prefix and the inbound UDP preflight.
