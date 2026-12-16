"""The inspector consumes real saved, replayed fictional APIC exports and files."""

import copy
import hashlib
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import apic_contract as api
from relaymap.apic_capture import collect
from relaymap.apic_input import Export, Responses
from relaymap.apic_projection_receipt import (
    MAX_RECEIPT_NUMBER,
    RECEIPT_LIMIT,
    inspect_apic_projection,
)
from relaymap.engine import digest, encode, recover, verify
from tests.apic_samples import EXAMPLE, document, envelope, scope, split


class APICProjectionReceipt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        cls.export = root / "export"
        cls.filenames = split(root / "class-files")
        cls.files = root / "files"
        cls.partial = root / "partial"
        cls.gap = root / "gap"
        cls.invalid = root / "invalid"
        cls.recovery = root / "recovery"
        selected = scope(["fabricNode", "topSystem"])
        # All workflows must remain strictly offline, including actual saved-run replay.
        with patch("socket.socket", side_effect=AssertionError("no network")):
            collect(None, Export(EXAMPLE), cls.export)
            collect(selected, Responses(cls.filenames), cls.files)
            ordinary = cls.filenames / "topSystem.json"
            cls.top_system = ordinary.read_bytes()
            interrupted = root / "interrupted"
            stop = threading.Event()
            with unittest.TestCase().assertRaises(InterruptedError):
                collect(selected, Responses(cls.filenames), interrupted, stop=stop,
                        progress=lambda *_: stop.set())
            recover(interrupted, cls.recovery)
            cls.partial_files = split(root / "partial-files")
            for key in ("lldpAdjEp", "vpcDom"):
                (cls.partial_files / (key + ".json")).write_bytes(envelope([]))
            (cls.partial_files / "topSystem.json").unlink()
            collect(
                scope(["fabricNode", "lldpAdjEp", "vpcDom", "topSystem", "fvTenant"]),
                Responses(cls.partial_files), cls.partial,
            )
            (cls.partial_files / "topSystem.json").write_bytes(
                encode({"imdata": [], "totalCount": "1"})
            )
            collect(selected, Responses(cls.partial_files), cls.invalid)
            changed = root / "export-gap.json"
            changed.write_bytes(envelope([{"unmodeledClass": {}}] + document()["imdata"]))
            cls.gap_original = changed.read_bytes()
            collect(None, Export(changed), cls.gap)
            cls.saved = {p: verify(p, expected=cls.pin(p)) for p in (
                cls.export, cls.files, cls.partial, cls.gap, cls.invalid, cls.recovery,
            )}

    @staticmethod
    def pin(root):
        return (root / "snapshot.sha256").read_text().strip()

    @staticmethod
    def body(root, folder, n):
        f = root / folder / (str(n) + ".json")
        return f.read_bytes() if f.exists() else None

    def inspect(self, root, n, **kwargs):
        supplied = {
            "expected": self.pin(root),
            "receipt_body": self.body(root, "requests", n),
            "projection_body": self.body(root, "projections", n),
            **kwargs,
        }
        with patch("socket.socket", side_effect=AssertionError("no transport")):
            return inspect_apic_projection(self.saved[root], n, **supplied)

    def test_bound_nested_export_uses_json_indices_and_ordered_names_only(self):
        raw = EXAMPLE.read_bytes()
        proof = self.inspect(self.export, 1, object_number=34, original_body=raw)
        self.assertEqual(proof["kind"], "apic_projection_receipt")
        self.assertEqual(proof["status"], "bound_original_projection")
        self.assertEqual(proof["original"], {"status": "matched_original", "bytes": len(raw)})
        self.assertTrue(proof["run"]["incomplete"])
        self.assertEqual(proof["run"]["source"], "apic_export")
        self.assertEqual(proof["run"]["contract"], 1)
        self.assertEqual(proof["run"]["snapshot"], self.saved[self.export]["id"])
        self.assertIsNone(proof["selection"]["planned_class"])
        self.assertEqual(proof["receipt"]["stored_objects"], 65)
        self.assertEqual(proof["receipt"]["input_objects"], 36)
        self.assertEqual(proof["receipt"]["input_sha256"], api.DEMO)
        self.assertEqual(proof["receipt"]["projection_sha256"], api.DEMO_PROJECTION)
        self.assertTrue(proof["receipt"]["sample"])
        self.assertEqual(proof["receipt"]["previous_anchor"], "capture_plan")
        self.assertEqual(proof["receipt"]["previous_receipt_sha256"],
                         proof["run"]["capture_plan_sha256"])
        self.assertEqual(proof["object"], {
            "number": 34, "projection_number": 34, "class": "fvRsBd",
            "schema_parent": "fvAEPg", "source_position": [24, 4, 1, 1],
            "present_fields": ["rn", "tnFvBDName"],
        })
        raw_item = json.loads(raw)["imdata"][23]["fvTenant"]["children"][3]
        raw_item = raw_item["fvAp"]["children"][0]["fvAEPg"]["children"][0]["fvRsBd"]
        self.assertEqual(sorted(proof["object"]["present_fields"]),
                         sorted(raw_item["attributes"]))
        report = encode(proof).decode()
        for value in raw_item["attributes"].values():
            self.assertNotIn(value, report)
        self.assertNotIn(str(EXAMPLE), report)
        self.assertNotIn("/api/", report)
        self.assertNotIn("GET ", report)
        self.assertNotIn('"fields":', report)

    def test_keeps_json_source_position_distinct_from_projection_ordinal(self):
        initial = self.inspect(self.export, 1, object_number=34)
        after = self.inspect(self.gap, 1, object_number=34, original_body=self.gap_original)
        self.assertEqual(after["status"], "bound_original_projection")
        self.assertEqual(after["receipt"]["omitted_objects"], 1)
        self.assertFalse(after["receipt"]["sample"])
        self.assertEqual(after["object"]["source_position"], [25, 4, 1, 1])
        self.assertEqual(after["object"]["projection_number"], initial["object"]["projection_number"])

    def test_projection_only_does_not_replay_or_claim_original(self):
        with patch("relaymap.apic_projection_receipt.api.project",
                   side_effect=AssertionError("original parser not allowed without input")):
            data = self.inspect(self.files, 2, object_number=6)
        self.assertEqual(data["status"], "projected_receipt_only")
        self.assertEqual(data["original"], {"status": "not_supplied", "bytes": None})
        self.assertEqual(data["receipt"]["class"], "topSystem")
        self.assertFalse(data["run"]["incomplete"])
        self.assertEqual(data["selection"]["planned_class"], "topSystem")
        self.assertEqual(data["object"]["number"], 6)
        self.assertEqual(data["object"]["projection_number"], 1)
        self.assertEqual(data["object"]["source_position"], [1])
        self.assertEqual(
            data["object"]["present_fields"],
            [k for k in api.FIELDS["topSystem"]
             if k in json.loads(self.top_system)["imdata"][0]["topSystem"]["attributes"]],
        )

    def test_selected_chain_digest_actual_envelope_and_scope_have_distinct_roles(self):
        data = self.inspect(self.partial, 2)
        run, receipt = data["run"], data["receipt"]
        physical = self.body(self.partial, "requests", 2)
        link = json.loads(physical)
        self.assertEqual(run["scope_plan_sha256"], self.saved[self.partial]["plan_sha256"])
        self.assertEqual(run["capture_plan_sha256"],
                         hashlib.sha256((self.partial / "plan.json").read_bytes()).hexdigest())
        self.assertEqual(run["capture_plan_sha256"], link["plan_sha256"])
        self.assertEqual(receipt["previous_anchor"], "receipt")
        self.assertEqual(receipt["previous_receipt_sha256"],
                         json.loads(self.body(self.partial, "requests", 1))["sha256"])
        self.assertEqual(receipt["receipt_sha256"], link.pop("sha256"))
        self.assertEqual(hashlib.sha256(encode(link)).hexdigest(), receipt["receipt_sha256"])
        self.assertEqual(hashlib.sha256(physical).hexdigest(), receipt["envelope_file_sha256"])
        self.assertEqual(run["chain_tail_sha256"],
                         json.loads(self.body(self.partial, "requests", 4))["sha256"])
        self.assertEqual(len({run["snapshot_sha256"], run["scope_plan_sha256"],
                              run["capture_plan_sha256"], run["chain_tail_sha256"],
                              receipt["receipt_sha256"], receipt["envelope_file_sha256"]}), 6)

    def test_distinguishes_export_unobserved_from_two_identical_class_empties(self):
        # Remove known LLDP and vPC roots, not from the selected diagnostic object.
        original = self.gap_original
        payload = json.loads(original)["imdata"]
        lacked = [item for item in payload if not ({"lldpAdjEp", "vpcDom"} & item.keys())]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            f = folder / "unobserved.json"
            f.write_bytes(envelope(lacked))
            root = folder / "export"
            collect(None, Export(f), root)
            pin = self.pin(root)
            projected = inspect_apic_projection(
                verify(root, expected=pin), 1, expected=pin,
                receipt_body=self.body(root, "requests", 1),
                projection_body=self.body(root, "projections", 1),
            )
        coverage = {r["class"]: r for r in projected["receipt"]["class_coverage"]}
        empties = []
        for n in (2, 3):
            data = self.inspect(self.partial, n, original_body=envelope([]))
            self.assertEqual(data["status"], "bound_original_projection")
            r = data["receipt"]
            self.assertEqual(r["outcome"], "verified_empty")
            self.assertEqual(r["stored_objects"], 0)
            self.assertEqual(r["input_objects"], 0)
            self.assertEqual(r["class_coverage"],
                             [{"class": r["class"], "state": "verified_empty", "objects": 0}])
            self.assertEqual(coverage[r["class"]],
                             {"class": r["class"], "state": "not_observed_in_export",
                              "objects": None})
            empties.append(r)
        self.assertEqual(empties[0]["input_sha256"], empties[1]["input_sha256"])
        self.assertEqual(empties[0]["projection_sha256"], empties[1]["projection_sha256"])
        self.assertNotEqual(empties[0]["receipt_sha256"], empties[1]["receipt_sha256"])

    def test_held_slots_never_become_zero_and_later_raw_doesnt_authorize(self):
        rejected = self.inspect(self.partial, 4, original_body=self.top_system)
        self.assertEqual((rejected["status"], rejected["reason"]), ("held", "receipt_rejected"))
        self.assertEqual(rejected["run"]["halt"], "missing_input")
        self.assertTrue(rejected["run"]["incomplete"])
        self.assertEqual(rejected["receipt"]["error"], "missing_input")
        self.assertEqual(rejected["receipt"]["outcome"], "rejected")
        for key in ("projection_bytes", "stored_objects", "input_objects", "omitted_objects",
                    "class_coverage", "input_sha256", "projection_sha256"):
            self.assertIsNone(rejected["receipt"][key])
        self.assertEqual(rejected["original"], {"status": "not_compared", "bytes": None})
        later = self.inspect(self.partial, 5,
                             original_body=(self.partial_files / "fvTenant.json").read_bytes())
        self.assertEqual((later["status"], later["reason"]), ("held", "receipt_not_reached"))
        self.assertEqual(later["selection"]["planned_class"], "fvTenant")
        self.assertIsNone(later["receipt"])
        self.assertEqual(later["original"], {"status": "not_compared", "bytes": None})
        out = self.inspect(self.partial, 6)
        self.assertEqual((out["status"], out["reason"]), ("held", "receipt_outside_plan"))
        self.assertIsNone(out["selection"]["planned_class"])
        self.assertIsNone(out["receipt"])
        count = self.inspect(self.invalid, 2)
        self.assertEqual((count["status"], count["reason"]), ("held", "receipt_rejected"))
        self.assertEqual(count["receipt"]["error"], "count_mismatch")

    def test_object_from_other_receipt_cannot_promote_a_matching_input(self):
        for root, receipt_n, object_n, original, why in (
            (self.files, 2, 1, self.top_system, "object_outside_selected_receipt"),
            (self.files, 1, 6, (self.filenames / "fabricNode.json").read_bytes(),
             "object_outside_selected_receipt"),
            (self.files, 2, 11, self.top_system, "object_outside_capture"),
            (self.partial, 2, 1, envelope([]), "object_outside_selected_receipt"),
        ):
            with self.subTest(receipt_n=receipt_n, object_n=object_n):
                out = self.inspect(root, receipt_n, object_number=object_n, original_body=original)
                self.assertEqual((out["status"], out["reason"]), ("held", why))
                self.assertEqual(out["original"]["status"], "matched_original")
                self.assertIsNone(out["object"])

    def test_mandatory_selected_bytes_and_no_substituting_a_nearby_slot(self):
        root = self.files
        linked = self.body(root, "requests", 2)
        data = self.body(root, "projections", 2)
        for kw, msg in (
            ({"receipt_body": None}, "receipt bytes are required"),
            ({"projection_body": None}, "projection bytes are required"),
            ({"receipt_body": linked + b" "}, "envelope or chain mismatch"),
            ({"receipt_body": self.body(root, "requests", 1)}, "envelope or chain mismatch"),
            ({"projection_body": data.rstrip(b"\n")}, "projection digest or size mismatch"),
            ({"projection_body": self.body(root, "projections", 1)}, "projection digest or size mismatch"),
            ({"original_requested": True}, "original bytes are required"),
            ({"original_body": self.top_system + b" "}, "original input digest mismatch"),
            ({"original_body": (self.filenames / "fabricNode.json").read_bytes()},
             "original input digest mismatch"),
        ):
            with self.subTest(msg=msg), self.assertRaisesRegex(ValueError, msg):
                self.inspect(root, 2, **kw)
        with self.assertRaisesRegex(ValueError, "no projection"):
            self.inspect(self.partial, 4, projection_body=data)
        with self.assertRaisesRegex(ValueError, "not expected"):
            self.inspect(self.partial, 5, receipt_body=linked)
        self.assertEqual(api.project(self.top_system + b" ", "topSystem"),
                         api.project(self.top_system, "topSystem"))

    def test_recomputes_original_projection_even_if_declared_input_hash_matches(self):
        row = json.loads(self.top_system)
        row["imdata"][0]["topSystem"]["attributes"]["name"] = "synthetic-alternate"
        changed = encode(row)
        snap = copy.deepcopy(self.saved[self.files])
        snap["apic"]["receipts"][1]["input_sha256"] = digest(changed)
        linked = json.loads(self.body(self.files, "requests", 2))
        linked.pop("sha256")
        linked["event"] = snap["apic"]["receipts"][1]
        linked["sha256"] = digest(encode(linked))
        snap["apic"]["receipt_sha256"] = linked["sha256"]
        with self.assertRaisesRegex(ValueError, "input projection mismatch"):
            inspect_apic_projection(snap, 2, expected=digest(encode(snap)), receipt_body=encode(linked),
                                    projection_body=self.body(self.files, "projections", 2),
                                    original_body=changed)

    def test_selected_global_object_matches_full_including_in_memory_field_values(self):
        for change in (
            lambda ob: ob["fields"].update(name="synthetic-not-this-row"),
            lambda ob: ob.update(position=[2]),
            lambda ob: ob.update(position=[True]),
            lambda ob: ob.update(number=7),
            lambda ob: ob.update(request=1),
            lambda ob: ob.update(kind="fabricNode"),
            lambda ob: ob.update(extra=True),
        ):
            snap = copy.deepcopy(self.saved[self.files])
            change(snap["apic"]["objects"][5])
            with self.assertRaisesRegex(ValueError, "differs from its selected projection"):
                inspect_apic_projection(
                    snap, 2, expected=digest(encode(snap)), object_number=6,
                    receipt_body=self.body(self.files, "requests", 2),
                    projection_body=self.body(self.files, "projections", 2),
                    original_body=self.top_system,
                )

    def test_expected_hash_and_size_cannot_make_noncanonical_projection_valid(self):
        good = self.body(self.files, "projections", 2)
        for broken in (
            good.rstrip(b"\n"),
            b'{"items":[],"items":' + good.split(b'"items":', 1)[1],
            b"\xef\xbb\xbf" + good,
            b"\xff" + good,
        ):
            snap = copy.deepcopy(self.saved[self.files])
            event = snap["apic"]["receipts"][1]
            snap["apic"]["stored_bytes"] += len(broken) - event["stored_bytes"]
            event.update(projection_sha256=digest(broken), stored_bytes=len(broken))
            linked = json.loads(self.body(self.files, "requests", 2))
            linked.pop("sha256")
            linked["event"] = event
            linked["sha256"] = digest(encode(linked))
            snap["apic"]["receipt_sha256"] = linked["sha256"]
            with self.assertRaisesRegex(ValueError, "invalid APIC canonical projection"):
                inspect_apic_projection(
                    snap, 2, expected=digest(encode(snap)), receipt_body=encode(linked),
                    projection_body=broken,
                )

    def test_explicit_original_selector_not_compared_when_held_without_reading(self):
        with patch("relaymap.apic_projection_receipt.api.project", side_effect=AssertionError):
            for folder, n, reason in (
                (self.partial, 4, "receipt_rejected"),
                (self.partial, 5, "receipt_not_reached"),
                (self.partial, 6, "receipt_outside_plan"),
                (self.recovery, 1, "requires_direct_offline_apic"),
            ):
                result = self.inspect(folder, n, original_requested=True)
                self.assertEqual((result["status"], result["reason"]), ("held", reason))
                self.assertEqual(result["original"], {"status": "not_compared", "bytes": None})

    def test_recomputed_seal_does_not_make_wrong_tail_or_count_valid(self):
        for key, value in (("receipt_sha256", "0" * 64), ("stored_bytes", True), ("halt", 0)):
            snap = copy.deepcopy(self.saved[self.files])
            snap["apic"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "saved chain boundary"):
                inspect_apic_projection(
                    snap, 2, expected=digest(encode(snap)),
                    receipt_body=self.body(self.files, "requests", 2),
                    projection_body=self.body(self.files, "projections", 2),
                )

    def test_recovery_and_unqualified_provider_never_inspect_the_original(self):
        with patch("relaymap.apic_projection_receipt.api.project", side_effect=AssertionError):
            rec = self.inspect(self.recovery, 1, original_body=self.top_system)
            self.assertEqual((rec["status"], rec["reason"]), ("held", "requires_direct_offline_apic"))
            self.assertEqual(rec["run"]["source"], "recovery")
            self.assertIsNone(rec["receipt"])
            self.assertEqual(rec["original"], {"status": "not_compared", "bytes": None})
            for fields in ({"source": api.LIVE}, {"provider": "not_apic"}, {"contract": True},
                           {"schema": 7.0}, {"contract": 2}):
                # Shape-only counterexamples; no current or live acquisition.
                altered = {**self.saved[self.files], **fields}
                out = inspect_apic_projection(altered, 2, expected=digest(encode(altered)),
                                              original_body=self.top_system)
                self.assertEqual((out["status"], out["reason"]), ("held", "requires_direct_offline_apic"))
                self.assertIsNone(out["receipt"])

    def test_bad_selectors_anchors_and_body_sizes_raise(self):
        s = self.saved[self.files]
        pin = self.pin(self.files)
        for n in (0, -1, True, 1.0, "1", MAX_RECEIPT_NUMBER + 1):
            with self.subTest(n=n), self.assertRaisesRegex(ValueError, "receipt number"):
                inspect_apic_projection(s, n, expected=pin)
        for n in (0, -1, True, 1.0, "1", api.MAX_ROWS + 1):
            with self.subTest(n=n), self.assertRaisesRegex(ValueError, "object number"):
                inspect_apic_projection(s, 2, expected=pin, object_number=n)
        for wrong in (None, 1, False, "", pin.upper(), pin[:-1], "z" * 64):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "snapshot SHA-256"):
                inspect_apic_projection(s, 2, expected=wrong)
        with self.assertRaisesRegex(ValueError, "snapshot digest mismatch"):
            inspect_apic_projection(s, 2, expected="0" * 64)
        with self.assertRaisesRegex(ValueError, "original selection"):
            inspect_apic_projection(s, 2, expected=pin, original_requested=1)
        for key, data in (
            ("receipt_body", b"x" * (RECEIPT_LIMIT + 1)),
            ("projection_body", bytearray(b"complete")),
            ("original_body", b""),
            ("original_body", b"x" * (api.CAPTURE_LIMIT + 1)),
        ):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "invalid APIC .* bytes"):
                inspect_apic_projection(s, 2, expected=pin, **{key: data})
