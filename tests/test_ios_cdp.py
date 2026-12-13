"""Simulated IOS CDP captures, with real file scheduling and offline replay."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import history, ios_cdp, journal, report
from relaymap.analysis import compare
from relaymap.catalog import parse
from relaymap.changes import changes
from relaymap.discovery import Eligibility
from relaymap.engine import Files, encode, run, verify
from relaymap.inventory import inventory
from relaymap.jobs import inspect_result
from relaymap.topology import links

ENTRY = "192.0.2.6"
MGMT = "192.0.2.7"
HEADER = "Management address(es):"
VALUE = "  IP address: " + MGMT
# Synthetic values in the section order of the two pinned NTC IOS recordings.
BLOCK = """Device ID: alias
Entry address(es):
  IP address: 192.0.2.6
Platform: cisco,  Capabilities: Switch
Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet1/0/2
Holdtime : 166 sec

Version :
Simulated software

advertisement version: 2
"""
FULL = BLOCK + HEADER + "\n" + VALUE + "\n"
AGREE = FULL.replace(VALUE, "  IP address: " + ENTRY)
SEP = "-------------------------\n"


def capture(text):
    raw = text.encode()
    rows = parse("cisco_ios", "cdp", raw)
    return {
        "dataset": "cdp",
        "rows": rows,
        "status": "ok",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "cdp_context": ios_cdp.context(raw, rows),
    }


def pool():
    return inventory(
        {
            "devices": [
                {
                    "name": "source",
                    "host": "192.0.2.1",
                    "platform": "cisco_ios",
                    "datasets": ["cdp"],
                },
                *[
                    {
                        "name": name,
                        "host": address,
                        "platform": "cisco_ios",
                        "seed": False,
                        "datasets": ["version"],
                    }
                    for name, address in (("entry", ENTRY), ("management", MGMT))
                ],
            ]
        }
    )


def record(result):
    return {**pool()[0].record(), "depth": 0, "results": [result]}


def allowed(result):
    return Eligibility(pool()).accepted(record(result))


def graph(result):
    return links([record(result), *[{**d.record(), "results": []} for d in pool()[1:]]])


class Roles(unittest.TestCase):
    def test_entry_only_never_authorizes_or_matches_a_management_ip(self):
        for text in (BLOCK, BLOCK + HEADER + "\n", BLOCK + HEADER + "  \n\n"):
            with self.subTest(text=text):
                result = capture(text)
                self.assertEqual(result["rows"][0]["mgmt_address"], ENTRY)
                self.assertEqual(result["cdp_context"][0]["state"], "entry_only")
                self.assertEqual(allowed(result), set())
                self.assertIsNone(graph(result)[0]["address"])
                self.assertEqual(graph(result)[0]["match"], "unresolved")

    def test_different_entry_and_management_select_only_the_explicit_address(self):
        result = capture(FULL)
        self.assertEqual(result["rows"][0]["mgmt_address"], ENTRY)
        self.assertEqual(
            result["cdp_context"],
            [
                {
                    "state": "entry_differs",
                    "entry_line": 3,
                    "management_line": 13,
                    "management_ipv4": MGMT,
                }
            ],
        )
        self.assertEqual(allowed(result), {MGMT})
        self.assertEqual(graph(result)[0]["target"], "management")
        self.assertEqual(graph(result)[0]["match"], "management_ip")
        [(value, proof)] = Eligibility(pool()).decisions(record(result))
        self.assertEqual(
            (value, proof["field"], proof["row"]), (MGMT, ios_cdp.FIELD, 1)
        )
        self.assertEqual(proof["sha256"], result["sha256"])

    def test_source_lines_survive_supported_line_endings_and_duplicate_neighbor_ids(
        self,
    ):
        for newline in ("\n", "\r\n", "\r\r\n"):
            with self.subTest(newline=newline):
                result = capture(
                    ("\n" + AGREE + "\n" + SEP + BLOCK).replace("\n", newline)
                )
                first, second = result["cdp_context"]
                self.assertEqual(
                    (first["state"], first["management_line"]), ("explicit", 14)
                )
                self.assertEqual(second["state"], "entry_only")
                self.assertEqual([e["address"] for e in graph(result)], [ENTRY, None])
                self.assertEqual(allowed(result), {ENTRY})

    def test_name_match_does_not_create_a_discovery_address(self):
        result = capture(BLOCK.replace("alias", "entry"))
        self.assertEqual(graph(result)[0]["match"], "exact_name")
        self.assertEqual(allowed(result), set())
        different = capture(FULL.replace("alias", "entry"))
        self.assertEqual(graph(different)[0]["match"], "conflict")
        self.assertEqual(allowed(different), set())

    def test_unproven_or_multiple_addresses_cannot_qualify(self):
        for text in (
            FULL + "  IP address: 192.0.2.8\n",
            FULL + "  IPv6 address: 2001:db8::1  (global unicast)\n",
            FULL + HEADER + "\n",
            FULL + VALUE + "\n",
            FULL.replace(HEADER, HEADER + " incomplete"),
            FULL.replace(VALUE, "  IP address: 192.0.2.999"),
            FULL.replace(VALUE, VALUE + " extra"),
            FULL.replace(VALUE, "\n" + VALUE),
            FULL.replace(HEADER, SEP + HEADER),
            FULL.replace("advertisement version: 2", ""),
            FULL + "Total cdp entries displayed : 2\n",
            FULL.replace(HEADER, "Total cdp entries displayed : 1\n" + HEADER),
            FULL + "Total cdp entries displayed : 1\nTotal cdp entries displayed : 1\n",
            FULL + "  Device ID: another\n",
        ):
            with self.subTest(text=text):
                result = capture(text)
                self.assertEqual(allowed(result), set())
                self.assertIsNone(graph(result)[0]["address"])

    def test_duplicate_result_cannot_share_an_address_across_rows(self):
        source = record(capture(AGREE))
        source["results"].append(capture(FULL))
        self.assertEqual(Eligibility(pool()).accepted(source), set())

    def test_unannotated_parser_row_and_misaligned_context_stay_ineligible(self):
        result = capture(FULL)
        result["cdp_context"] *= 2
        self.assertEqual(allowed(result), set())
        del result["cdp_context"]
        self.assertEqual(allowed(result), set())
        self.assertIsNone(graph(result)[0]["address"])

    def test_unlisted_ip_cannot_expand_an_inventory(self):
        result = capture(FULL.replace(MGMT, "192.0.2.88"))
        self.assertEqual(allowed(result), set())
        self.assertIsNone(graph(result)[0]["target"])

    def test_other_platforms_and_protocols_keep_their_evidence_fields(self):
        for platform, dataset in (("cisco_nxos", "cdp"), ("cisco_ios", "lldp")):
            with self.subTest(platform=platform, dataset=dataset):
                device = record(
                    {
                        "dataset": dataset,
                        "status": "ok",
                        "sha256": "c" * 64,
                        "rows": [{"mgmt_address": MGMT, "neighbor_name": "alias"}],
                    }
                )
                device["platform"] = platform
                self.assertEqual(Eligibility(pool()).accepted(device), {MGMT})
                self.assertEqual(links([device])[0]["address"], MGMT)


# The two entry-only layouts are distinct. For each test, use a source with
# a listed conditional target equal to the original entry address.
WLC_SAMPLE = (
    Path(__file__).resolve().parents[1]
    / "examples/wireless/responses/campus-air/cdp.txt"
)
XR_SAMPLE = """-------------------------
Device ID: remote
SysName : remote
Entry address(es):
  IPv4 address: 192.0.2.6
Platform: cisco,  Capabilities: Router
Interface: GigabitEthernet0/0/0/0
Port ID (outgoing port): GigabitEthernet0/0/0/1
Holdtime : 166 sec

Version :
Simulated software

advertisement version: 2
"""


class EntryOnly(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("no login"))
        )
        self.inputs = self.root / "inputs"
        (self.inputs / "source").mkdir(parents=True)
        self.samples = (
            (ios_cdp.XR, XR_SAMPLE, "IOS XR", 5),
            (
                ios_cdp.WLC,
                WLC_SAMPLE.read_text().replace("192.0.2.1", ENTRY),
                "AireOS",
                4,
            ),
        )

    def run_capture(self, platform, text):
        items = [d.record() for d in pool()]
        items[0]["platform"] = platform
        devices = inventory({"devices": items})
        (self.inputs / "source/cdp.txt").write_bytes(text.encode())
        out = self.root / platform
        calls = []

        class Trace(Files):
            def collect(self, device, limit, stop):
                calls.append(device.host)
                yield from super().collect(device, limit, stop)

        snap = run(devices, Trace(self.inputs), out)
        self.assertEqual(calls, [devices[0].host])
        self.assertEqual(verify(out), snap)
        self.assertEqual([d["round"] for d in snap["discovery"]], [1, None, None])
        self.assertIsNone(snap["links"][0]["address"])
        return out, snap["devices"][0]["results"][0]

    def test_authoritative_entry_lines_keep_native_columns_but_cannot_start_work(self):
        for platform, text, label, line in self.samples:
            with self.subTest(platform=platform):
                out, result = self.run_capture(platform, text)
                self.assertEqual(result["rows"][0]["mgmt_address"], ENTRY)
                self.assertEqual(result["cdp_context"][0]["entry_line"], line)
                self.assertEqual(result["cdp_context"][0]["state"], "entry_only")
                html = (out / "report.html").read_text("utf8")
                self.assertIn(label + " CDP address evidence", html)
                self.assertIn("These rows cannot qualify", html)
                self.assertIn("mgmt_address (entry)", html)

    def test_an_ios_management_layout_cannot_be_applied_to_xr_or_aireos(self):
        for platform, text, _, _ in self.samples:
            with self.subTest(platform=platform):
                out, result = self.run_capture(
                    platform, text + "\n" + HEADER + "\n" + VALUE + "\n"
                )
                self.assertIsNone(result["cdp_context"][0]["management_ipv4"])
                self.assertEqual(
                    result["cdp_context"][0]["state"], "layout_unconfirmed"
                )
                item = json.loads((out / "journal/0.json").read_bytes())
                item["results"][0]["cdp_context"] = capture(FULL)["cdp_context"]
                (out / "journal/0.json").write_bytes(encode(item))
                with self.assertRaisesRegex(ValueError, "CDP"):
                    verify(out)

    def test_old_unmatched_entry_text_is_never_a_new_management_match(self):
        for platform, text, _, _ in self.samples:
            with self.subTest(platform=platform):
                _, result = self.run_capture(platform, text)
                table = dict(result)
                del table["cdp_context"]
                table["rows"] = ios_cdp.legacy(
                    text.encode(), table["rows"], platform=platform
                )
                source = {**record(table), "platform": platform, "session": {}}
                self.assertFalse(Eligibility(pool()).accepted(source))
                passive = links([source])
                self.assertIsNone(passive[0]["address"])
                ios_cdp.historical_labels([source], passive, {})
                self.assertEqual(passive[0]["address"], ENTRY)
                self.assertEqual(passive[0]["match"], "unresolved")
                self.assertIsNone(passive[0]["target"])
                reserved = links([source])
                ios_cdp.historical_labels([source], reserved, {"entry": ENTRY})
                self.assertIsNone(reserved[0]["address"])
                others = [source, {**pool()[1].record(), "results": []}]
                listed = links(others)
                ios_cdp.historical_labels(others, listed, {})
                self.assertIsNone(listed[0]["address"])
                self.assertIsNone(listed[0]["target"])
                self.assertIsNone(links([source])[0]["address"])

    def test_only_entry_profiles_and_ios_use_the_new_gate(self):
        self.assertEqual(ios_cdp.PROFILES, {"cisco_xr", "cisco_ios", "cisco_wlc_ssh"})
        for platform in ("cisco_nxos", "juniper_junos", "arista_eos"):
            self.assertFalse(ios_cdp.covered(platform, "cdp"))
            with self.assertRaises(ValueError):
                ios_cdp.context(b"", [], platform=platform)
        for platform in ios_cdp.PROFILES:
            self.assertFalse(ios_cdp.covered(platform, "lldp"))
            self.assertFalse(ios_cdp.covered(platform, "ap_cdp"))


class Collection(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("no login"))
        )
        self.input = self.root / "responses"
        (self.input / "source").mkdir(parents=True)

    def collect(self, text, name="run", *, devices=None, **kwargs):
        (self.input / "source/cdp.txt").write_bytes(text.encode())
        calls = []

        class Trace(Files):
            def collect(self, device, limit, stop):
                calls.append(device.name)
                yield from super().collect(device, limit, stop)

        path = self.root / name
        data = run(devices or pool(), Trace(self.input), path, **kwargs)
        self.assertEqual(data, verify(path))
        return data, calls

    def test_conditional_file_reads_need_management_evidence(self):
        data, calls = self.collect(FULL)
        self.assertEqual(calls, ["source", "management"])
        self.assertEqual([r["round"] for r in data["discovery"]], [1, None, 2])
        proof = data["discovery"][2]["evidence"][0]
        self.assertEqual(proof["field"], ios_cdp.FIELD)
        self.assertEqual(proof["row"], 1)
        self.assertEqual(proof["sha256"], hashlib.sha256(FULL.encode()).hexdigest())
        path = self.root / "run"
        html = (path / "report.html").read_text(encoding="utf8")
        self.assertIn("IOS CDP address evidence", html)
        self.assertIn("mgmt_address (entry)", html)
        self.assertEqual((path / "raw/0-cdp.bin").read_bytes(), FULL.encode())

    def test_accepted_native_table_without_management_holds_both_targets(self):
        data, calls = self.collect(BLOCK)
        self.assertEqual(calls, ["source"])
        self.assertEqual(data["devices"][0]["results"][0]["status"], "ok")
        self.assertEqual(
            [r["reason"] for r in data["discovery"]],
            ["seed", "not_observed", "not_observed"],
        )

    def test_active_journal_cannot_drop_edit_or_retype_address_evidence(self):
        self.collect(AGREE)
        out = self.root / "run"
        file = out / "journal/0.json"
        saved = file.read_bytes()
        for key, value in (
            ("management_ipv4", MGMT),
            ("management_line", True),
            ("entry_line", 3.0),
            ("state", "entry_only"),
            (None, None),
        ):
            with self.subTest(key=key):
                obj = json.loads(saved)
                item = obj["results"][0]
                if key is None:
                    del item["cdp_context"]
                else:
                    item["cdp_context"][0][key] = value
                file.write_bytes(encode(obj))
                with self.assertRaisesRegex(ValueError, "journal|CDP"):
                    verify(out)

    def test_native_rows_are_unchanged_when_separate_evidence_changes(self):
        before, _ = self.collect(BLOCK, "before", devices=pool()[:1])
        after, _ = self.collect(FULL, "after", devices=pool()[:1])
        first = before["devices"][0]["results"][0]
        second = after["devices"][0]["results"][0]
        self.assertEqual(first["rows"], second["rows"])
        self.assertNotEqual(
            history._table(first)["rows_sha256"], history._table(second)["rows_sha256"]
        )
        [delta] = compare(before, after)["changed"]
        self.assertEqual(delta["cdp_address_changes"], 1)
        self.assertEqual((delta["removed"], delta["added"]), ([], []))
        [change] = changes(before, after)["datasets"]
        self.assertEqual(
            (change["kind"], change["cdp_address_changes"]), ("rows_changed", 1)
        )
        self.assertIn("CDP address evidence changed", report.workspace(after, before))

    def test_cosmetic_source_line_drift_does_not_change_history(self):
        a = capture(FULL)
        b = capture("\n\n" + FULL)
        self.assertNotEqual(a["cdp_context"], b["cdp_context"])
        self.assertEqual(
            history._table(a)["rows_sha256"], history._table(b)["rows_sha256"]
        )
        self.assertFalse(ios_cdp.role_change(a, b))

    def test_inspection_pages_evidence_with_its_row(self):
        snapshot, _ = self.collect(BLOCK + SEP + FULL)
        second = inspect_result(self.root / "run", "source", "cdp", offset=1, limit=1)
        self.assertEqual(
            second["cdp_context"],
            snapshot["devices"][0]["results"][0]["cdp_context"][1:],
        )
        self.assertEqual(second["cdp_context"][0]["management_ipv4"], MGMT)
        self.assertEqual(len(second["rows"]), 1)

    def test_retained_source_uses_the_same_rule_on_selective_refresh(self):
        self.collect(FULL)
        prior = self.root / "run"
        data, calls = self.collect(
            BLOCK,
            "later",
            refresh=prior,
            selected=["entry", "management"],
            expected=(prior / "snapshot.sha256").read_text().strip(),
            allow_retained=True,
        )
        self.assertEqual(calls, ["management"])
        self.assertEqual(data["discovery"][2]["evidence"][0]["basis"], "retained")
        self.assertEqual(data["discovery"][1]["reason"], "not_observed")

    def test_legacy_reconstruction_requires_proof_of_the_original_role(self):
        for i, text in enumerate((AGREE, FULL, BLOCK)):
            folder = self.root / str(i)
            self.collect(text, str(i))
            plan = json.loads((folder / "plan.json").read_bytes())
            plan["versions"]["relaymap"] = "0.34.0"
            original = json.loads((folder / "journal/0.json").read_bytes())
            del original["results"][0]["cdp_context"]
            with self.subTest(text=text):
                if text != AGREE:
                    with self.assertRaisesRegex(ValueError, "legacy IOS CDP"):
                        journal.reconstruct(
                            folder / "raw", 0, pool()[0], plan, original
                        )
                else:
                    prior = journal.reconstruct(
                        folder / "raw", 0, pool()[0], plan, original
                    )
                    self.assertNotIn("cdp_context", prior["results"][0])
                    [(address, proof)] = Eligibility(pool()).decisions(prior)
                    self.assertEqual((address, proof["field"]), (ENTRY, "mgmt_address"))
                    self.assertEqual(links([prior])[0]["address"], ENTRY)
                    table = prior["results"][0]
                    self.assertFalse(ios_cdp.role_change(table, capture(AGREE)))
                    self.assertEqual(
                        history._table(table)["rows_sha256"],
                        history._table(capture(AGREE))["rows_sha256"],
                    )
                    self.assertEqual(
                        ios_cdp.role_change(table, capture(FULL)),
                        {"cdp_address_changes": 1},
                    )
                    self.assertEqual(
                        Eligibility(pool()).accepted(json.loads(encode(prior))), set()
                    )
