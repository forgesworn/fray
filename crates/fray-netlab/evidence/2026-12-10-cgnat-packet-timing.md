# IPv4 packet timing under competing upload

On 10 December 2026, two direct IPv4 pairs ran the same Netlab binaries
built from `3494bf12e5761d07c04d8036de267f10cc773d46`. A wired home Linux
host ran 16 seats at 60 Hz, with one seat on giffgaff LTE CGNAT and 15 on
the off-site Linux client. The LTE probe used the cellular network with
Wi-Fi enabled. Each arm ran ten measured seconds after a one-second
warm-up, with a receiver-counted TCP upload throughout the measurement
window. The bulk arm sent four 128 KiB transfers at a budget of 96 KiB/s
total. The LTE seat and three wired seats received the transfers.
The temporary router forward and source-scoped firewall rules were removed.

| Pair and order | Upload control / bulk, Mbit/s | Control minimum snapshots / inputs | Bulk minimum snapshots / inputs | Worst-player p99 age increase |
| --- | --- | --- | --- | --- |
| 1, control first | 3.415 / 3.499 | 599 / 600 | 599 / 600 | −10.754 to +13.458 ms |
| 2, bulk first | 3.499 / 3.488 | 600 / 600 | 600 / 600 | −15.909 to +8.604 ms |

All eight transfers arrived in order. Both pairs passed the per-seat
98% delivery floor and the 16.667 ms p99 age-increase bound. The earlier
[one-tick miss with the same seat distribution](https://github.com/forgesworn/fray/pull/56)
remains part of the field results.

## Packet timing at both Linux endpoints

Linux software packet timestamps on Ethernet packet sockets recorded
outgoing test traffic on the home host and incoming test traffic at the
off-site client. Filters scoped each capture to the test port and its
remote address. A fingerprint of the first 24 bytes of the encrypted
UDP payload matched packets across address translation, keeping unique
matches with equal UDP payload sizes. The packet sockets reported zero
capture drops. Each machine converted its local timestamps to monotonic
time. The wall-clock to monotonic offset varied by less than one
microsecond over each capture.

Each row below is a host tick with a concurrent delay on LTE and wired
gameplay-only seats. It has exactly one matched 1,020–1,199-byte UDP
payload per wired flow within two milliseconds after the host tick.
The table shows the span of capture times after the tick and the median
increase across the 15 packets between the two packet taps. The reference
is each wired flow's median tap-to-tap time in the first measured second,
before the bulk start. Application delay uses host submission to client
poll with the same first-second reference per seat. Each increase
subtracts a same-arm reference, cancelling fixed clock offsets.

| Pair and arm | Host tick | Home Ethernet capture after tick | Median wired tap-to-tap increase | LTE / median gameplay-only wired application increase |
| --- | --- | --- | --- | --- |
| 1 control | 4.199980 s | 35–193 µs | 20.525 ms | 20.951 / 20.524 ms |
| 1 bulk | 6.334670 s | 33–173 µs | 18.319 ms | 19.475 / 17.910 ms |
| 2 bulk | 7.983121 s | 69–285 µs | 20.450 ms | 19.699 / 20.302 ms |
| 2 control | 1.551506 s | 49–187 µs | 23.706 ms | 27.121 / 23.634 ms |

In these events, nearly all the additional wired application delay was
already present at the off-site packet tap. The interval between the
taps includes the home NIC, router and uplink, WAN transit, and the
off-site receive path. The captures leave the individual component
unresolved. LTE was sampled at home egress and in the application only.
The wired flows share one off-site machine and internet connection.

## Reproduce the comparison

Replay pairs 1 and 2 from the
[compressed traces](2026-12-10-cgnat-packet-timing.jsonl.gz) with the
[paired-clock verifier](../wan-field-results.md#paired-clock-ipv4-results).
Both pairs return exit 0.

For each arm, `packet_timing.wired_matches` stores rows of home egress
microseconds since the host clock anchor midpoint, off-site ingress
microseconds since the first captured off-site packet, UDP payload bytes,
and anonymous flow number. For each flow, take the median of ingress
minus egress for `1020 <= bytes < 1200` and
`1000000 <= egress < 2000000`. Subtract that median from each packet's
ingress minus egress. Read the median of the resulting values for the
15 matching flows with egress in `[host_tick_us, host_tick_us + 2000)`.
The archive includes capture counts and LTE egress times and sizes.
The packet identities, addresses, ports and fingerprints were discarded.
