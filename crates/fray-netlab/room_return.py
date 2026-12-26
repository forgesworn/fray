"""Compare a full room with and without transfers across two interface changes."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from handover import check_seat, interval, require
from return_route import capture

CHECKER = Path(__file__).resolve().parents[2] / ".github/scripts/check-fray-wan.jq"


def moving_seat(host, clients, marks, bulk):
    # The first launched probe owns the changing interfaces. Admission
    # order at the host can differ, so match by authenticated identity.
    client = clients[0]
    seats = {seat["client_id"]: seat for seat in host["seats"]}
    require(len(host["seats"]) == len(seats) == len(clients) == 16
            and set(seats) == {c["client_id"] for c in clients}, "unmatched room")
    seat = seats[client["client_id"]]
    require(host["seconds"] == 10 and host["adaptive_bulk"] is False
            and host["bulk_bytes_per_second"] == (98304 if bulk else None)
            and seat["transfer_recipient"] is bulk, "wrong workload for moving seat")
    result = check_seat(host, seat, client, marks)
    chunks = client["chunk_arrivals_us"]
    require(len(chunks) == (128 if bulk else 0) and client["invalid_reliable_chunks"] == 0,
            "wrong moving seat chunk count")
    if bulk:
        require(all(type(t) is int and t >= 0 for t in chunks) and chunks == sorted(chunks)
                and chunks[-1] == client["transfer_complete_client_us"], "invalid chunk timing")
        # Use only client polls known to be on a particular leg. A chunk
        # inside either switch interval cannot establish progress there.
        anchor = client["clock_anchor"]
        low, high = interval((anchor["lower_us"], anchor["upper_us"]))
        out, back = marks["out"], marks["back"]
        windows = [(1_000_000, out[0] - high), (out[1] - low, back[0] - high),
                   (back[1] - low, 11_000_000)]
        for leg, (lo, hi) in zip(result["legs"], windows):
            leg["chunks"] = sum(lo <= t < hi for t in chunks)
            require(leg["chunks"] > 0, "no moving seat download progress on a leg")
    return result


def save_arm(directory, name, host, clients, marks):
    result = moving_seat(host, clients, marks, name == "bulk")
    # Only aggregate reports and per-run seat numbers enter jq. Omit
    # packet traces and use a private, temporary directory for the pair.
    aliases = {client["client_id"]: f"seat-{n:02}" for n, client in enumerate(clients)}
    for row in [*host["seats"], *clients]:
        row["client_id"] = aliases[row["client_id"]]
        for field in ("input_arrivals", "snapshot_arrivals", "input_submissions", "snapshot_submissions"):
            row.pop(field, None)
    (directory / (name + "_host")).write_text(json.dumps(host))
    (directory / (name + "_clients")).write_text("\n".join(map(json.dumps, clients)))
    return result


def strict(directory):
    args = ["jq", "-nce", "--arg", "family", "ipv4",
            "--argjson", "require_continuity", "true",
            "--argjson", "require_input_continuity", "true"]
    for name in ("control_host", "control_clients", "bulk_host", "bulk_clients"):
        args.extend(["--slurpfile", name, str(directory / name)])
    proc = subprocess.run([*args, "-f", str(CHECKER)], capture_output=True, text=True, timeout=30)
    if proc.returncode == 5:
        return 5, {"error": proc.stderr.strip()}
    require(proc.returncode in (0, 1, 2), "cannot run WAN checker")
    # jq halt_error prints the full verdict to stderr on a timing miss.
    verdict = json.loads(proc.stdout if proc.returncode == 0 else proc.stderr)
    require(verdict["input_continuity"] != "unrecorded", "missing input continuity")
    return proc.returncode, verdict


def compare(binary, first):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        moving = {}
        for name in (first, "bulk" if first == "control" else "control"):
            moving[name] = save_arm(directory, name, *capture(binary, full=True, bulk=name == "bulk"))
        code, verdict = strict(directory)
        return {"first": first, "moving": moving, "strict_exit": code, "room": verdict}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="native Linux fray-netlab executable")
    parser.add_argument("--first", choices=("control", "bulk"), required=True)
    args = parser.parse_args()
    try:
        report = compare(args.binary.resolve(strict=True), args.first)
        print(json.dumps(report, indent=2))
        sys.exit(report["strict_exit"])
    except (KeyError, ValueError, TypeError, OSError, subprocess.SubprocessError) as error:
        print(f"room comparison failed: {error}", file=sys.stderr)
        sys.exit(5)
