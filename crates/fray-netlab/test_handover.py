"""Counterexamples for return-route checks."""

import copy
import unittest

from handover import check
from room_return import moving_seat


def reports():
    # Client process zero is 20 s into the boot. Host ticks lead it by 2 s.
    anchor = {"group": "phone", "lower_us": 19_999_999, "upper_us": 20_000_001}
    marks = {"group": "phone", "out": [22_000_000, 22_200_000],
             "back": [24_000_000, 24_200_000]}
    ticks = [start + n * 16667 for start in (1_100_000, 2_400_000, 4_400_000)
             for n in range(10)]
    seat = {"client_id": "seat", "left_during_window": False, "snapshots_sent": 30, "input_arrivals": [
        {"sequence": i, "client_tick_us": t, "host_read_us": t + 2_002_000,
         "host_poll_us": t + 2_003_000} for i, t in enumerate(ticks)]}
    host = {"clients": 1, "joined_seats": 1, "offered_updates_per_seat": 480, "seconds": 8, "seats": [seat]}
    client = {"client_id": "seat", "disconnected": False, "seconds": 8,
              "inputs_sent_in_window": 30, "clock_anchor": anchor, "path": "Lan",
              "freshness": {"clock_offset": {"lower_us": -2_001_000, "upper_us": -1_999_000}},
              "snapshot_arrivals": [
                  {"sequence": i, "host_tick_us": t + 2_000_000,
                   "client_read_us": t + 2000, "client_poll_us": t + 3000}
                  for i, t in enumerate(ticks)]}
    return host, client, marks


class Handover(unittest.TestCase):
    def test_three_legs_with_independent_clocks(self):
        result = check(*reports())
        self.assertEqual([leg["inputs"] for leg in result["legs"]], [10] * 3)
        self.assertEqual([leg["snapshots"] for leg in result["legs"]], [10] * 3)
        self.assertEqual(result["legs"][1]["input_after_confirmation_upper_us"], 204001)
        self.assertEqual(result["legs"][2]["snapshot_after_confirmation_upper_us"], 203001)
        self.assertGreater(result["max_input_gap_us"], 100000)
        self.assertFalse(result["within_100ms"])
        self.assertFalse(result["input_delivery"]["at_least_98pct"])
        self.assertEqual(result["snapshot_delivery"]["received"], 30)

    def test_reject_unproven_run(self):
        for key, value in [("client_id", "other"), ("disconnected", True),
                           ("path", "Relayed"), ("seconds", 6)]:
            h, c, m = reports()
            c[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(h, c, m)
        h, c, m = reports()
        h["seats"][0]["left_during_window"] = True
        with self.assertRaises(ValueError):
            check(h, c, m)

    def test_no_credit_for_a_replay_queue_or_uncertain_boundary(self):
        for direction in ("inputs", "snapshots"):
            for mutation in ("duplicate", "old", "late", "missing", "ambiguous"):
                h, c, m = reports()
                inputs = direction == "inputs"
                arrivals = h["seats"][0]["input_arrivals"] if inputs else c["snapshot_arrivals"]
                sender, receiver = ("client", "host") if inputs else ("host", "client")
                if mutation == "duplicate":
                    arrivals[10] = copy.copy(arrivals[9])
                elif mutation == "old":
                    arrivals[10][sender + "_tick_us"] -= 500_000
                elif mutation == "late":
                    arrivals[19][receiver + "_poll_us"] += 2_000_000
                elif mutation == "missing":
                    arrivals[10][receiver + "_read_us"] = None
                else:
                    m["out"][1] = 22_400_000
                with self.subTest(direction=direction, mutation=mutation), self.assertRaises(ValueError):
                    check(h, c, m)

    def test_invalid_marks(self):
        for changes in [{"group": "different"}, {"out": [22, 21]},
                        {"back": [22_170_000, 22_300_000]}, {"out": [True, 2]}]:
            h, c, m = reports()
            m.update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                check(h, c, m)


def room():
    host, client, marks = reports()
    host.update(seconds=10, clients=16, joined_seats=16, offered_updates_per_seat=600,
                bulk_bytes_per_second=98304, adaptive_bulk=False)
    host["seats"][0]["transfer_recipient"] = True
    host["seats"][:0] = [{"client_id": str(i)} for i in range(15)]
    client.update(seconds=10, chunk_arrivals_us=[1_500_000] * 42 + [3_000_000] * 43
                  + [5_000_000] * 43, invalid_reliable_chunks=0, transfer_complete_client_us=5_000_000)
    return host, [client] + [{"client_id": str(i)} for i in range(15)], marks


class FullRoom(unittest.TestCase):
    def test_match_moving_seat_by_identity(self):
        h, clients, marks = room()
        result = moving_seat(h, clients, marks, True)
        self.assertEqual([leg["chunks"] for leg in result["legs"]], [42, 43, 43])
        h.update(bulk_bytes_per_second=None)
        h["seats"][-1]["transfer_recipient"] = False
        clients[0].update(chunk_arrivals_us=[], transfer_complete_client_us=None)
        moving_seat(h, clients, marks, False)

    def test_reject_changed_load_and_ambiguous_chunks(self):
        for case in ("duplicate", "recipient", "adaptive", "rate", "missing", "switch", "order", "end"):
            h, clients, marks = room()
            chunks = clients[0]["chunk_arrivals_us"]
            if case == "duplicate":
                clients[1]["client_id"] = "seat"
            elif case == "recipient":
                h["seats"][-1]["transfer_recipient"] = False
            elif case == "adaptive":
                h["adaptive_bulk"] = True
            elif case == "rate":
                h["bulk_bytes_per_second"] //= 2
            elif case == "missing":
                chunks.pop()
            elif case == "switch":
                chunks[42:85] = [2_200_000] * 43
            elif case == "order":
                chunks[42] = 4_000_000
            else:
                clients[0]["transfer_complete_client_us"] += 1
            with self.subTest(case=case), self.assertRaises(ValueError):
                moving_seat(h, clients, marks, True)


if __name__ == "__main__":
    unittest.main()
