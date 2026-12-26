"""Check a same-destination WAN probe against observed client route changes.

Print only aggregate timings. A recovery pass does not certify smooth play
or establish which physical network the operator selected.
"""

import argparse
import json
import sys


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def interval(bounds):
    low, high = bounds
    require(type(low) is int and type(high) is int and low <= high, "invalid clock bounds")
    return low, high


def updates(rows, sender, receiver, offset):
    """Bound generation and poll on the client's elapsed clock."""
    previous = -1
    last_poll = -1
    for row in rows:
        seq = row["sequence"]
        tick = row[sender + "_tick_us"]
        read = row[receiver + "_read_us"]
        poll = row[receiver + "_poll_us"]
        require(all(type(t) is int and t >= 0 for t in (seq, tick, poll)), "invalid arrival")
        require(seq > previous and poll >= last_poll, "replayed or unordered arrival")
        previous, last_poll = seq, poll
        if read is None:
            continue
        require(type(read) is int and 0 <= read <= poll, "invalid read time")
        # The offset is client minus host. Use the earliest possible tick
        # and latest possible poll, including the wait in Fray's queue.
        if sender == "host":
            tick += offset[0]
        else:
            read += offset[1]
            poll += offset[1]
        require(tick <= read, "arrival precedes generation")
        yield tick, poll


def check(host, client, marks):
    require(host["clients"] == host["joined_seats"] == len(host["seats"]) == 1,
            "expected one authenticated seat")
    return check_seat(host, host["seats"][0], client, marks)


def check_seat(host, seat, client, marks):
    require(seat["client_id"] and seat["client_id"] == client["client_id"]
            and seat["left_during_window"] is False and client["disconnected"] is False,
            "lost or changed seat")
    require(client["path"] in ("Lan", "Direct"), "expected a non-relayed connection")
    seconds = client["seconds"]
    require(seconds == host["seconds"] and 5 <= seconds <= 45, "different or invalid windows")
    anchor = client["clock_anchor"]
    require(anchor["group"] and anchor["group"] == marks["group"], "different clock group")
    start, end = interval((anchor["lower_us"], anchor["upper_us"]))
    bounds = client["freshness"]["clock_offset"]
    offset = interval((bounds["lower_us"], bounds["upper_us"]))
    out, back = interval(marks["out"]), interval(marks["back"])
    warm = 1_000_000
    stop = warm + int(seconds * 1_000_000)
    # Exclude both switch intervals and any points ambiguous because of
    # clock resolution. Keep only the common portion of the two windows.
    legs = [(max(warm, warm + offset[1]), out[0] - end),
            (out[1] - start, back[0] - end),
            (back[1] - start, min(stop, stop + offset[0]))]
    require(all(lo < hi for lo, hi in legs), "route marks overlap or lie outside play")
    result = {"legs": [{} for _ in legs]}
    planned = ((stop - warm) * 60 + 999_999) // 1_000_000
    require(planned == host["offered_updates_per_seat"], "expected a 60 Hz trace")
    for name, rows, sender, receiver in [
        ("input", seat["input_arrivals"], "client", "host"),
        ("snapshot", client["snapshot_arrivals"], "host", "client"),
    ]:
        stream = list(updates(rows, sender, receiver, offset))
        for index, (lo, hi) in enumerate(legs):
            polls = [poll for tick, poll in stream if lo <= tick and poll < hi]
            require(len(polls) >= 10, f"leg {index + 1} has only {len(polls)} fresh {name}s")
            result["legs"][index][name + "s"] = len(polls)
            if index:
                # Upper bound from confirmation, excluding time spent
                # switching. Receiver gaps below also cover the switch.
                result["legs"][index][name + "_after_confirmation_upper_us"] = (
                    polls[0] + end - (out if index == 1 else back)[1]
                )
        # Use the sender's window for delivery, as in check-fray-wan.jq.
        sent = client["inputs_sent_in_window"] if sender == "client" else seat["snapshots_sent"]
        received = sum(warm <= row[sender + "_tick_us"] < stop for row in rows)
        require(type(sent) is int and received <= sent, "inconsistent send count")
        offered = max(planned, sent)
        result[name + "_delivery"] = {
            "received": received, "offered": offered, "at_least_98pct": received * 100 >= offered * 98
        }
        # Measure gaps in the receiver's own window, including both edges.
        times = [warm] + [r[receiver + "_poll_us"] for r in rows
                          if warm <= r[receiver + "_poll_us"] < stop] + [stop]
        result["max_" + name + "_gap_us"] = max(b - a for a, b in zip(times, times[1:]))
    result["within_100ms"] = max(result["max_input_gap_us"], result["max_snapshot_gap_us"]) <= 100_000
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("host", "client", "marks"):
        parser.add_argument(name, type=argparse.FileType("r"))
    args = parser.parse_args()
    try:
        print(json.dumps(check(json.load(args.host), json.load(args.client), json.load(args.marks))))
    except (ValueError, KeyError, IndexError, TypeError, OverflowError) as error:
        sys.exit(f"handover failed: {error}")
