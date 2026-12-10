# Competing upload and game packet delay on IPv4

On 10 December 2026, Netlab ran two 30-second pairs on the same direct
IPv4 setup as the [packet timing runs](2026-12-10-cgnat-packet-timing.md).
Each arm used 16 seats at 60 Hz, one seat on giffgaff LTE CGNAT and 15 on
the off-site Linux machine. All arms carried gameplay without Fray bulk
transfers. The added TCP upload was receiver-counted and covered the
full measurement window in each loaded arm. Unloaded arms still carried
gameplay and any ambient traffic. The 30-second comparisons used
opposite arm orders.

| Pair and arm | Added upload, Mbit/s | Home Ethernet TX, Mbit/s | Minimum snapshots / inputs | Eligible ticks / host ticks | Wired p99 / peak above early baseline | Ticks at least 30 ms above baseline |
| --- | --- | --- | --- | --- | --- | --- |
| 1 without upload | — | 8.342 | 1800 / 1800 | 1790 / 1800 | 8.303 / 15.784 ms | 0 |
| 1 with upload | 3.486 | 12.087 | 1794 / 1800 | 1760 / 1801 | 35.719 / 78.674 ms | 19 |
| 2 with upload | 3.499 | 12.112 | 1799 / 1800 | 1793 / 1800 | 16.035 / 48.468 ms | 7 |
| 2 without upload | — | 8.344 | 1800 / 1799 | 1794 / 1801 | 7.891 / 17.744 ms | 0 |

All arms exceeded the 98% delivery floor. Both orders produced more
wired transit variation with the added upload. The wired transit peaks
were 78.674 ms at host time 29.299923 s in pair 1 and 48.468 ms at
11.983509 s in pair 2. The LTE and wired application traces showed
comparable jumps on the same ticks. Matched packets reached the home
Ethernet tap within 0.17 ms of both ticks. The captures place the wired delay between the two Linux taps,
an interval that includes both NICs, the home router and the WAN.

With clock drift included, the cross-arm change in wired transit p99 was **+8.097 to
+46.263 ms** in pair 1 and **−11.200 to +25.310 ms** in pair 2. The first
pair showed an increase during the captured intervals. The second
interval includes zero.

## Replay the paired comparison

The [packet timing archive](2026-12-10-cgnat-upload-packet-isolation.jsonl.gz)
uses the same packet match format as the
[packet timing runs](2026-12-10-cgnat-packet-timing.md#reproduce-the-comparison).
Use an eligible host tick when there is exactly one 1,020–1,199-byte
UDP payload match per wired flow in the first 2,000 µs after that tick.
For variation within an arm, subtract each flow's median tap-to-tap
time over egress times from 1,000,000 through 1,999,999 µs. Take the
median of the 15 resulting differences per eligible tick. The table
uses the nearest-rank p99 and maximum of those per-tick medians.

For the clock-drift comparison, add `offsite_origin_since_first_arm_us`
to each ingress time and `host_origin_since_first_arm_us` to each egress
time. Take the median of ingress minus egress per eligible tick, then
the nearest-rank p99 of those medians for each arm. Subtract the
without-upload p99 from the with-upload p99. Use an assumed
combined clock drift of 200 ppm over the longest of the observed
egress span, the observed ingress span, and the separation between
host origins plus 30 seconds and 2 ms. Round the allowance up to a
microsecond, then add 2 µs.
Both archives retain relative times and anonymous flow labels.

## Switching the upload during play

Two more 16-seat rooms ran for 45 measured seconds each with the same
gameplay and no Fray bulk. Each room had one 31-second added TCP upload.
The first room started it before the measurement window and stopped it
mid-room. The second room started it mid-room and ran it through the
end of the window. An initial attempt ended without a host report.
Both reported rooms completed after the harness began draining the
host report stream alongside the clients.

Compare the two 16-second intervals immediately before and after the
switch, leaving a two-second guard on each side of the switch. The
switch time is the first received TCP block when the upload starts
and the last received TCP block when it stops. The off-site Linux
machine timestamped the upload receipts and game-packet ingress on
the same clock. Both rooms exceeded the 98% delivery floor, with
minimum snapshots / inputs of 2697 / 2700 and 2699 / 2700, respectively.

| Room | Added upload during analysis phase, Mbit/s | Eligible ticks without / with upload | Wired p99 change with upload, observed and bounded | Peak above idle reference without / with upload |
| --- | --- | --- | --- | --- |
| Upload first | 3.447 | 944 / 938 | +3.699 ms, bounded by −3.502 to +10.900 ms | 9.822 / 22.722 ms |
| Upload last | 3.482 | 956 / 956 | +4.104 ms, bounded by −3.099 to +11.307 ms | 31.383 / 31.385 ms |

Each within-room p99 interval includes zero. The upload-last room
recorded a 31 ms transit excursion even before the added upload
started. Across both test designs, the wired path can show excursions
during gameplay alone, and one isolated pair showed a higher wired
transit p99 with the upload. The endpoint captures still
bracket the WAN path and the two NICs.

Replay the switches using the
[within-room traces](2026-12-10-cgnat-upload-packet-transitions.jsonl.gz).
For each eligible tick, take the median ingress minus egress for its
15 matched packets. Include a tick in a phase if all 15 ingress
timestamps lie within that phase. Take the nearest-rank p99 of the
eligible tick medians per phase, subtract the idle value from the
upload value. Use the same 200 ppm combined clock drift assumption
over the longest of the observed egress span, the observed ingress
span, and the span between the first and last eligible ticks across
both phases plus 2 ms. Round the allowance up to a microsecond,
then add 2 µs. For the peak
column, subtract each flow's median tap-to-tap time in the idle phase
before computing the per-tick median and selecting its maximum.
The loaded-phase upload mean uses the complete one-second receipt
buckets inside the analysis phase.

## Comparing two competing upload rates with Fray bulk

The same wired home host, off-site Linux client and giffgaff LTE Pixel
ran four 30-second pairs at revision
`3494bf12e5761d07c04d8036de267f10cc773d46`. Each arm had 16 seats at
60 Hz, with one seat on the Pixel and 15 on the wired Linux client. Both
arms received a paced, receiver-counted TCP upload for the full gameplay
window. Each bulk arm sent four ordered 128 KiB transfers at 96 KiB/s
total, with one recipient on LTE. The two pairs at each upload rate used
opposite arm orders. The phone used cellular binding with Wi-Fi enabled.
The temporary UDP forward and source-scoped firewall rules were removed
between batches and after the final pair.

| Pair and order | Target upload, Mbit/s | Measured upload control / bulk, Mbit/s | Home Ethernet TX control / bulk, Mbit/s | Minimum control snapshots / inputs | Minimum bulk snapshots / inputs | Worst-player p99 increase | Verifier |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| 1, control first | 1.75 | 1.744 / 1.740 | 10.231 / 10.403 | 1796 / 1800 | 1795 / 1800 | −17.852 to +16.193 ms | Pass |
| 2, bulk first | 3.50 | 3.467 / 3.441 | 12.090 / 12.221 | 1799 / 1800 | 1799 / 1799 | −16.340 to +16.925 ms | Inconclusive |
| 3, control first | 3.50 | 3.421 / 3.409 | 12.011 / 12.178 | 1795 / 1800 | 1798 / 1800 | −17.496 to +15.623 ms | Pass |
| 4, bulk first | 1.75 | 1.741 / 1.746 | 10.244 / 10.399 | 1796 / 1800 | 1799 / 1800 | −17.262 to +16.295 ms | Pass |

All 16 transfers completed in order, each within 5.882 seconds of the
first bulk submission. Both pairs at 1.75 Mbit/s passed the 16.667 ms
p99 budget. At 3.50 Mbit/s, one pair passed and the other's upper bound
exceeded the budget by 0.258 ms. The p99 intervals overlap across both
rates. This series leaves the effect of reducing the competing upload on
worst-player p99 age unresolved.

Before the measured series, a 1.75 Mbit/s control completed and the
matching bulk arm disconnected the LTE seat before it received its first
snapshot. A second attempt exceeded the controller's host-report
deadline. The controller then allowed time for seating, gameplay and
report collection, and the full series restarted.

To reproduce the pairs, use the [direct IPv4 setup](../wan-field-results.md#direct-ipv4-with-time-series-samples),
with 30 measured seconds, the specified upload rates and the listed arm
order. Pace the receiver-counted upload for 44 seconds, starting about
one second before launching the host. Confirm the upload started before
the gameplay window and ended after it. Set the Pixel's clock group to
`lte-pixel` and the Linux probes' clock group to `wired-offsite`. Launch
the LTE seat first, then launch the wired probes at 250 ms intervals about
four seconds later. Confirm the host assigned four recipients for each
bulk arm, including the LTE seat. The
[per-seat archive](2026-12-10-cgnat-upload-headroom.jsonl.gz) retains
anonymous seat labels, clock anchors, delivery and transfer counters,
the receiver-counted upload and home Ethernet TX series. Unpack it and
run the [paired checker](../wan-field-results.md#paired-clock-ipv4-results)
with `FAMILY=ipv4` and `PAIR=1` through `4`. Expect exits 0, 1, 0 and 0.
