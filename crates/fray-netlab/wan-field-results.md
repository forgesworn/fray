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
EVIDENCE=crates/fray-netlab/evidence/2026-12-09-ipv4.jsonl
arm_report() {
  jq -c --argjson pair "$PAIR" --arg arm "$1" \
    "select(.pair == \$pair and .arm == \$arm) | $2" "$EVIDENCE"
}
jq -ne --arg family ipv4 \
  --slurpfile control_host <(arm_report control '.host') \
  --slurpfile control_clients <(arm_report control '.clients[]') \
  --slurpfile bulk_host <(arm_report bulk '.host') \
  --slurpfile bulk_clients <(arm_report bulk '.clients[]') \
  -f .github/scripts/check-fray-wan.jq
```
