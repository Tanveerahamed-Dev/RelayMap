"""Simulated health responses. Every supported layout is sourced in docs/ios-health.md."""

import unittest
from unittest.mock import patch

from relaymap import ios_health as health

HEAD = "Head Total(b) Used(b) Free(b) Lowest(b) Largest(b)"
CPU = "Processor 1000AB0 1000 400 600 80 201"
IO = "I/O 200000 200 30 170 160 114"
DRIVER = "Driver te 30C8 100 80 20 14 17"
AUX = "lsmpi_io 40AA7C1 100 20 80 34 40"
CLOCK = "15:04:05.006 UTC Thu Feb 29 2024"
PEERS = "address ref clock st when poll reach delay offset disp"
SYS = "* sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured"
MASTER = "* master (synced), # master (unsynced), + selected, - candidate, ~ configured"
ACTIVE = "*~192.0.2.11 198.51.100.1 3 25 64 377 4.2 -8.59 1.6"
WAIT = "~192.0.2.12 .INIT. 16 - 64 0 0.000 0.000 15937."
SAMPLES = {
    "memory": [HEAD, CPU, IO, DRIVER],
    "clock": ["*" + CLOCK],
    "ntp": [PEERS, ACTIVE, WAIT, SYS],
}


class HealthReader(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def accepted(self, name, lines):
        text = "\n".join(lines)
        rows = health.parse(name, text)
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(tuple(row), health.COLUMNS[name])
            self.assertTrue(all(isinstance(cell, str) for cell in row.values()))
        notes = health.annotations(name, text, rows)
        self.assertEqual(len(notes), len(rows))
        return rows, notes

    def declined(self, name, lines):
        with self.assertRaisesRegex(
            ValueError,
            r"^(empty_output|unrecognized_output|invalid_value|incomplete_output|ambiguous_output|unsupported_control|line_too_long|unsupported_dataset)$",
        ):
            health.parse(name, "\n".join(lines))

    def test_fixed_requests_and_distinct_layouts(self):
        self.assertEqual(
            list(health.COMMANDS.items()),
            [
                ("memory", "show memory statistics"),
                ("clock", "show clock"),
                ("ntp", "show ntp associations"),
            ],
        )
        self.assertEqual([len(health.COLUMNS[k]) for k in health.COMMANDS], [7, 6, 11])
        for name, sample in SAMPLES.items():
            rows, notes = self.accepted(name, sample)
            for sep in ("\n", "\r\n", "\r\r\n"):
                display = sep + sep.join(sample) + sep
                self.assertEqual(health.parse(name, display), rows)
                self.assertEqual(health.annotations(name, display, rows), notes)
            for other, other_lines in SAMPLES.items():
                if other != name:
                    self.declined(other, sample)
                    self.declined(name, sample + other_lines)
        self.declined("unlisted", SAMPLES["memory"])

    def test_incomplete_or_mixed_displays_cannot_expose_partial_rows(self):
        for name, sample in SAMPLES.items():
            for ending in ("", "\x00", "\x1b[K", "--More--", "!" * 4097):
                self.declined(name, [] if not ending else [*sample, ending])
            self.declined(name, sample + sample)
            with self.assertRaisesRegex(ValueError, "^incomplete_output$"):
                health.annotations(name, "\n".join(sample), [])

    def test_pools_retain_their_original_labels_and_independent_totals(self):
        rows, notes = self.accepted("memory", SAMPLES["memory"])
        self.assertEqual([r["name"] for r in rows], ["Processor", "I/O", "Driver te"])
        self.assertEqual(
            rows[0],
            {
                "name": "Processor",
                "head": "1000AB0",
                "total": "1000",
                "used": "400",
                "free": "600",
                "lowest": "80",
                "largest": "201",
            },
        )
        self.assertEqual(
            [n["state"] for n in notes],
            ["processor_pool", "additional_pool", "additional_pool"],
        )
        self.assertTrue(all(n["tracekey_present"] is False for n in notes))
        self.assertEqual(self.accepted("memory", [HEAD, CPU])[0], rows[:1])

    def test_optional_trace_reference_never_becomes_a_memory_pool(self):
        trace = "Tracekey : 1#" + "0" * 32
        rows, notes = self.accepted("memory", [trace, "", HEAD, CPU, AUX])
        self.assertEqual([r["name"] for r in rows], ["Processor", "lsmpi_io"])
        self.assertTrue(all(n["tracekey_present"] for n in notes))
        self.assertNotIn("0" * 32, repr((rows, notes)))
        for lines in (
            [trace, HEAD, IO],
            [trace, trace, HEAD, CPU],
            [HEAD, CPU, trace],
            [trace[:-32], HEAD, CPU],
            [trace[:-1], HEAD, CPU],
        ):
            self.declined("memory", lines)

    def test_missing_pools_unbalanced_counters_and_invalid_extremes(self):
        for lines in (
            [HEAD],
            [CPU],
            [HEAD, IO],
            [HEAD, CPU, CPU],
            [HEAD, CPU, IO, IO],
            [HEAD, CPU, IO[:-5]],
            [HEAD, CPU, CPU.replace("Processor", "other")],
            [HEAD, CPU.replace("1000AB0", "not-a-head")],
            [HEAD, CPU + " 1"],
            [HEAD, CPU.replace("400", "401")],
            [HEAD, CPU.replace("400", "1400")],
            [HEAD, CPU.replace(" 80 ", " 601 ")],
            [HEAD, CPU.replace("201", "601")],
            [HEAD, CPU.replace("400", "-400")],
            [HEAD.replace("Total(b)", "Total"), CPU],
        ):
            self.declined("memory", lines)

    def test_clock_marks_are_distinct_even_when_the_six_clock_values_agree(self):
        for marker, state in (("*", "asterisk"), (".", "period"), ("", "unmarked")):
            rows, notes = self.accepted("clock", [marker + CLOCK])
            self.assertEqual(
                rows,
                [
                    {
                        "time": "15:04:05.006",
                        "timezone": "UTC",
                        "dayweek": "Thu",
                        "month": "Feb",
                        "day": "29",
                        "year": "2024",
                    }
                ],
            )
            self.assertEqual(notes, [{"state": state, "marker": marker}])

    def test_bad_date_time_weekday_or_extra_clock_rejected(self):
        for value in (
            "*." + CLOCK,
            CLOCK + " trailing",
            CLOCK.replace("2024", "2023"),
            CLOCK.replace("Thu", "Fri"),
            CLOCK.replace("15:", "24:"),
            CLOCK.replace(".006", ""),
            CLOCK.replace("04:", "60:"),
            CLOCK.replace("05.", "60."),
            CLOCK.replace(" UTC ", " "),
        ):
            self.declined("clock", [value])
        self.declined("clock", [CLOCK, "*" + CLOCK])

    def test_ntp_preserves_octal_reach_dispersion_tokens_and_order(self):
        rows, notes = self.accepted("ntp", [PEERS, ACTIVE, WAIT, WAIT, SYS])
        self.assertEqual(
            rows[0],
            {
                "mode_code": "*",
                "configured": "~",
                "remote": "192.0.2.11",
                "refid": "198.51.100.1",
                "stratum": "3",
                "receive_time": "25",
                "poll": "64",
                "reach": "377",
                "delay": "4.2",
                "offset": "-8.59",
                "disp": "1.6",
            },
        )
        self.assertEqual(rows[1], rows[2])
        self.assertEqual(len(rows), 3)
        self.assertEqual((rows[1]["receive_time"], rows[1]["disp"]), ("-", "15937."))
        self.assertNotIn("jitter", rows[0])
        self.assertEqual(
            notes[0],
            {"state": "reach_nonzero", "legend": "sys_peer", "role": "sys.peer"},
        )
        self.assertEqual(
            notes[1], {"state": "reach_zero", "legend": "sys_peer", "role": None}
        )

    def test_roles_follow_each_supplied_legend(self):
        both = [PEERS, ACTIVE.replace("*~", "+~")]
        current, current_notes = self.accepted("ntp", both + [SYS])
        older, older_notes = self.accepted("ntp", both + [MASTER])
        self.assertEqual(current, older)
        self.assertEqual(current_notes[0]["role"], "candidate")
        self.assertEqual(older_notes[0]["role"], "selected")
        self.declined("ntp", [PEERS, ACTIVE.replace("*~", "x~"), MASTER])

    def test_end_of_day_is_not_silently_reinterpreted_as_midnight(self):
        self.declined("clock", [CLOCK.replace("15:04:05.006", "24:00:00.000")])

    def test_two_marked_addresses_are_ambiguous_in_both_legends(self):
        for legend in (SYS, MASTER):
            self.declined(
                "ntp", [PEERS, ACTIVE, ACTIVE.replace(".11 ", ".12 "), legend]
            )
            rows, _ = self.accepted("ntp", [PEERS, ACTIVE, ACTIVE, legend])
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0], rows[1])

    def test_oversized_decimal_cells_withhold_the_entire_peer_table(self):
        for value in ("4.2", "-8.59", "1.6"):
            for length in (17, 3000):
                self.declined(
                    "ntp", [PEERS, WAIT, ACTIVE.replace(value, "4" * length), SYS]
                )

    def test_ntp_needs_body_and_both_boundaries(self):
        for lines in (
            [PEERS, SYS],
            [ACTIVE, SYS],
            [PEERS, ACTIVE],
            [PEERS, ACTIVE, SYS, SYS],
            [PEERS, ACTIVE, SYS, WAIT],
            [PEERS.replace("disp", "jitter"), ACTIVE, SYS],
        ):
            self.declined("ntp", lines)
        words = ACTIVE.split()
        for i, token in enumerate(words):
            self.declined(
                "ntp", [PEERS, WAIT, " ".join(words[:i] + words[i + 1 :]), SYS]
            )
            self.declined("ntp", [PEERS, ACTIVE + " " + token, SYS])
        for bad in ("3779", "378", "400", "777"):
            self.declined("ntp", [PEERS, ACTIVE.replace("377", bad), SYS])
        for bad in (
            ACTIVE.replace("192.0.2.11", "192.0.2.256"),
            ACTIVE.replace(" 3 ", " 17 "),
            ACTIVE.replace(" 64 ", " 0 "),
            ACTIVE.replace("4.2", "4..2"),
            ACTIVE.replace("1.6", "-1.6"),
            ACTIVE[:-1],
            WAIT.replace(".INIT.", ".UNRECOGNIZED."),
        ):
            self.declined("ntp", [PEERS, ACTIVE, bad, SYS])

    def test_annotations_refuse_another_display_or_reordered_rows(self):
        text = "\n".join(SAMPLES["ntp"])
        rows = health.parse("ntp", text)
        with self.assertRaisesRegex(ValueError, "^incomplete_output$"):
            health.annotations("ntp", text, list(reversed(rows)))
        with self.assertRaisesRegex(ValueError, "^incomplete_output$"):
            health.annotations("ntp", text.replace("377", "0"), rows)
