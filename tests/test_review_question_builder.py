"""Test the native builder's headless model, exclusive save and callback."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from relaymap.engine import Files, run
from relaymap.evidence_review import build_saved_review
from relaymap.inventory import inventory, read_json
from relaymap import review_question_builder as builder
from relaymap.review_request import validate_review_request

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


def draft():
    result = builder._QuestionSet()
    result.set("interface-address", "facts", {"device": "floor-01", "table": "addresses"})
    result.set("local-endpoint", "endpoint", {"device": "floor-01", "address": "192.0.2.1", "vlan": "10"})
    result.set("neighbor", "adjacency", {"source": "core-01", "target": "floor-02"})
    result.set("oneway", "rib", {"device": "border-01", "destination": "198.51.100.55", "vrf": "default"})
    result.set("why-plan", "feature_plan", {"device": "border-01", "goal": "ipv4-rib", "vrf": "default"})
    return result


class ModelTests(unittest.TestCase):
    def test_five_kinds_order_exact_defaults_and_nonlossy_literals(self):
        model = draft()
        values = model.manifest()
        self.assertEqual(list(x["kind"] for x in values["questions"]), [
            "facts", "endpoint", "adjacency", "rib", "feature_plan",
        ])
        self.assertEqual(values, validate_review_request(values))
        facts, local, adjacency, rib, why = model.rows
        self.assertEqual((facts["offset"], facts["limit"], local["vlan"]), (0, 64, 10))
        self.assertIs(adjacency["one_sided"], False)
        self.assertEqual((rib["max_hops"], rib["vrf"], why["vrf"]), (16, "default", "default"))
        facts["device"] = "changed after reading"
        self.assertEqual(model.rows[0]["device"], "floor-01")
        model.set("oneway", "rib", {"device": "Edge-A", "destination": "198.51.100.55",
                                  "vrf": "@unnamed", "max_hops": "2"}, replace=3)
        self.assertEqual(model.rows[3]["device"], "Edge-A")
        self.assertEqual((model.rows[3]["vrf"], model.rows[3]["max_hops"]), ("@unnamed", 2))
        model.set("why-plan", "feature_plan", {"device": "floor-01", "goal": "endpoint"}, replace=4)
        self.assertIsNone(model.rows[4]["vrf"])

    def test_invalid_or_external_forms_do_not_replace_prior_answers(self):
        model = draft()
        old = model.manifest()
        for kind, values in (
            ("query", {"device": "floor-01"}),
            ("facts", {"device": "floor-01", "command": "not a field"}),
            ("facts", {"device": "floor-01", "table": "routes"}),
            ("facts", {"device": "floor-01", "limit": "257"}),
            ("endpoint", {"device": "floor-01", "address": "::1", "vlan": "10"}),
            ("endpoint", {"device": "floor-01", "address": "192.0.2.1", "vlan": "4095"}),
            ("adjacency", {"source": "floor-01", "target": "floor-02", "one_sided": "true"}),
            ("rib", {"device": "border-01", "destination": "198.51.100.55", "vrf": ""}),
            ("rib", {"device": "border-01", "destination": "198.51.100.55", "vrf": "default ; test"}),
            ("feature_plan", {"device": "floor-01", "goal": "endpoint", "vrf": "default"}),
        ):
            with self.subTest(kind=kind, values=values), self.assertRaises(ValueError):
                model.set("interface-address", kind, values, replace=0)
            self.assertEqual(model.manifest(), old)

    def test_empty_duplicate_stale_and_twenty_fifth_are_refused(self):
        model = builder._QuestionSet()
        with self.assertRaisesRegex(ValueError, "1 to 24"):
            model.manifest()
        for i in range(24):
            self.assertEqual(model.new_id(), f"question-{i + 1}")
            model.set(model.new_id(), "facts", {"device": "demo-floor"})
        with self.assertRaisesRegex(ValueError, "1 to 24"):
            model.set("extra", "facts", {"device": "demo-floor"})
        with self.assertRaisesRegex(ValueError, "duplicate"):
            model.set("question-2", "facts", {"device": "demo-floor"}, replace=0)
        with self.assertRaisesRegex(ValueError, "replace"):
            model.set("other", "facts", {"device": "demo-floor"}, replace=24)
        model.remove(0)
        self.assertEqual(model.new_id(), "question-1")
        self.assertEqual(len(model.rows), 23)
        self.assertEqual(model.rows[0]["id"], "question-2")


class SavedQuestionTests(unittest.TestCase):
    def test_verified_local_creation_and_callback_precedes_no_review(self):
        with TemporaryDirectory(prefix="RelayMap Questions ") as folder:
            output = Path(folder) / "My saved question set.json"
            model = draft()
            delivered = []
            with patch("socket.socket", side_effect=AssertionError("builder must not open a connection")):
                saved, notified = builder._save_and_notify(
                    output, model, lambda path: delivered.append((path, read_json(path))),
                )
            self.assertEqual((saved, notified), (output, True))
            self.assertEqual(delivered, [(output, model.manifest())])
            self.assertEqual(list(Path(folder).iterdir()), [output])
            if os.name != "nt":
                self.assertEqual(output.stat().st_mode & 0o077, 0)
            before = output.read_bytes()
            with self.assertRaises(FileExistsError):
                builder._save_and_notify(output, model, Mock(side_effect=AssertionError("not saved twice")))
            self.assertEqual(output.read_bytes(), before)

    def test_bad_destinations_never_request_network_or_implicit_parent_creation(self):
        model = draft()
        for path in ("https://example.test/questions.json", r"\\server\share\questions.json",
                     "//server/share/questions.json", r"C:relative\questions.json", "question.html"):
            with (self.subTest(path=path), patch.object(builder, "local_output") as probe,
                  self.assertRaisesRegex(ValueError, "local JSON file|ending in .json")):
                builder._save_and_notify(path, model)
            probe.assert_not_called()
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for path in (root / "missing" / "test.json", root / "NUL.json", str(root / "child" / ".." / "test.json")):
                with self.subTest(path=path), self.assertRaises((OSError, ValueError)):
                    builder._save_and_notify(path, model)
            self.assertFalse(list(root.iterdir()))

    def test_existing_files_symlinks_and_failed_verification_do_not_notify(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            model = draft()
            callback = Mock()
            output = root / "readback-check.json"
            with patch.object(builder, "read_file", return_value=b"altered while checking"):
                with self.assertRaisesRegex(ValueError, "changed before readback"):
                    builder._save_and_notify(output, model, callback)
            callback.assert_not_called()
            link = root / "other.json"
            try:
                link.symlink_to(output)
            except OSError:
                return  # Standard Windows accounts may not create test symlinks.
            original = output.read_bytes()
            with self.assertRaises(FileExistsError):
                builder._save_and_notify(link, model, callback)
            callback.assert_not_called()
            self.assertEqual(output.read_bytes(), original)
            self.assertTrue(link.is_symlink())


    def test_protected_output_in_either_snapshot_stops_without_reading_it(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            selected, baseline, outside = (root / part for part in ("selected", "baseline", "reviews"))
            for place in (selected, baseline, outside):
                place.mkdir()
            nested = baseline / "nested"
            nested.mkdir()
            for dst in (selected / "question.json", nested / "question.json"):
                with (self.subTest(path=dst), patch.object(builder, "read_file",
                      side_effect=AssertionError("protected source bodies must not be read")),
                      self.assertRaisesRegex(ValueError, "outside the selected snapshot")):
                    builder._save_and_notify(dst, draft(), protected_folders=(selected, baseline))
                self.assertFalse(dst.exists())
            allowed = outside / "question.json"
            builder._save_and_notify(allowed, draft(), protected_folders=(selected, baseline))
            self.assertTrue(allowed.is_file())

    def test_checks_same_directory_alias_after_validating_local_source(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            selected = root / "selected"
            selected.mkdir()
            output = root / "review-questions.json"
            with (patch.object(Path, "samefile", autospec=True, return_value=True) as identity,
                  self.assertRaisesRegex(ValueError, "outside the selected snapshot")):
                builder._save_and_notify(output, draft(), protected_folders=(selected,))
            identity.assert_called_once_with(root, selected)
            self.assertFalse(output.exists())

    def test_unsafe_missing_and_too_many_protected_folders_fail_closed(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            output = root / "review-questions.json"
            for location in ("https://example.test/snapshot", r"\\server\share\show"):
                with (patch.object(builder, "local_folder") as local, self.subTest(location=location),
                      self.assertRaisesRegex(ValueError, "clear that field")):
                    builder._save_and_notify(output, draft(), protected_folders=(location,))
                local.assert_not_called()
            with self.assertRaisesRegex(ValueError, "clear that field"):
                builder._save_and_notify(output, draft(), protected_folders=(root / "missing",))
            with self.assertRaisesRegex(ValueError, "at most two"):
                builder._save_and_notify(output, draft(), protected_folders=(root, root, root))
            self.assertFalse(output.exists())
            builder._save_and_notify(output, draft(), protected_folders=("", None))
            self.assertTrue(output.is_file())

    def test_callback_error_does_not_delete_verified_questions(self):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "kept.json"
            model = draft()
            broken_callback = Mock(side_effect=RuntimeError)
            saved, notified = builder._save_and_notify(output, model, broken_callback)
            self.assertEqual((saved, notified), (output, False))
            broken_callback.assert_called_once_with(output)
            self.assertEqual(read_json(output), model.manifest())

    def test_real_review_entry_accepts_builder_file_from_shipped_fixture(self):
        with (TemporaryDirectory() as folder,
              patch("socket.socket", side_effect=AssertionError("both fixture creation and review are offline"))):
            root = Path(folder)
            model = draft()
            output, _ = builder._save_and_notify(root / "my-questions.json", model)
            source = root / "local snapshot"
            run(inventory(read_json(LAB / "inventory.json")), Files(LAB / "after"), source)
            target = root / "independent review"
            result = build_saved_review(source, output, target)
            self.assertEqual(result["integrity"], "verified")
            review = read_json(target / "review.json", 16 << 20)
            self.assertEqual([r["request"] for r in review["questions"]], list(model.rows))
            self.assertIn("no_captured_match", review["questions"][3]["evidence"]["evidence_gaps"])
            self.assertEqual(review["questions"][1]["evidence"]["candidate"]["port"], "Gi1/0/24")
            self.assertEqual((target / "request.json").read_bytes(), output.read_bytes())

    def test_vendor_endpoint_follows_exact_printed_context_in_the_real_review(self):
        with (TemporaryDirectory() as folder,
              patch("socket.socket", side_effect=AssertionError("saved question and fixture remain offline"))):
            model = builder._QuestionSet()
            fields = {"device": "eos-local", "address": "198.51.100.82", "vlan": "381", "vrf": "Site.Blue"}
            model.set("eos-right", "vendor_endpoint", fields)
            model.set("eos-wrong", "vendor_endpoint", dict(fields, vrf="default"))
            self.assertEqual(model.rows[0]["vrf"], "Site.Blue")
            for bad in ("", "@unnamed", "all", "../scoped"):
                with self.subTest(context=bad), self.assertRaisesRegex(ValueError, "literal saved ARP context"):
                    model.set("bad", "vendor_endpoint", dict(fields, vrf=bad))
            root = Path(folder)
            questions, _ = builder._save_and_notify(root / "vendor-questions.json", model)
            source, target = root / "saved device evidence", root / "saved review"
            run(inventory(read_json(LAB / "vendor-endpoints.json")), Files(LAB / "vendor-endpoints"), source)
            result = build_saved_review(source, questions, target)
            self.assertEqual(result["counts"], {"recorded": 1, "needs_review": 1})
            page = (target / "index.html").read_bytes()
            self.assertIn(b"Et14/2", page)
            self.assertIn(b"FDB VRF is unprinted", page)


class ControllerTests(unittest.TestCase):
    def test_headless_save_refuses_unstaged_fields_and_calls_parent_only_after_write(self):
        with TemporaryDirectory() as folder:
            instance = object.__new__(builder._QuestionBuilder)
            instance.questions = draft()
            instance.window, instance.status, instance.dialogs, instance._destroy = Mock(), Mock(), Mock(), Mock()
            instance.on_saved = Mock()
            instance.protected_folders = ()
            output = Path(folder) / "native-written.json"
            instance.dialogs.asksaveasfilename.return_value = str(output)
            instance._draft_changed = Mock(return_value=True)
            self.assertEqual(instance._save(), "break")
            instance.dialogs.asksaveasfilename.assert_not_called()
            self.assertIn("current draft", instance.status.set.call_args.args[0])
            instance._draft_changed.return_value = False
            self.assertEqual(instance._save(), "break")
            instance.on_saved.assert_called_once_with(output)
            instance._destroy.assert_called_once_with()
            self.assertEqual(instance.saved_rows, instance.questions.rows)
            self.assertEqual(read_json(output), instance.questions.manifest())

    def test_close_does_not_discard_new_edits_after_an_earlier_save(self):
        instance = object.__new__(builder._QuestionBuilder)
        instance.questions = draft()
        instance.saved_rows = instance.questions.rows
        instance.questions.remove(0)
        instance._draft_changed = Mock(return_value=False)
        instance.messages, instance.window, instance._destroy = Mock(), Mock(), Mock()
        instance.messages.askyesno.return_value = False
        self.assertEqual(instance._close(), "break")
        instance._destroy.assert_not_called()
        instance.messages.askyesno.assert_called_once()

    def test_native_window_reuses_panel_if_a_display_exists(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("Tk not installed")
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("No usable local Tk display")
        try:
            first = builder.open_question_builder(root)
            self.assertEqual(builder.open_question_builder(root), first)
            app = root._relaymap_question_builder
            self.assertEqual(app.count.get(), "0 / 24")
            app._close()
            self.assertFalse(first.winfo_exists())
        finally:
            root.destroy()
