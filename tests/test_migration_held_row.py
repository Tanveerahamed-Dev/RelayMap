"""Fictional Files replay: richer display of held rows without rewriting projects."""

from csv import DictReader
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest, encode, verify
from relaymap.inventory import read_json
from relaymap.vendor_endpoint_review import explain_saved_vendor_endpoint
from tests.test_route_evidence import LAB, cli


def _fingerprint(root):
    return {p.relative_to(root).as_posix(): (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
            for p in root.rglob("*") if p.is_file()}


class HeldMigrationRowTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(TemporaryDirectory(prefix="Fictional worksheet FDB ")))
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("no network")))
        cls.enterClassContext(patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no external program")))
        target = cls.root / "Target"
        rc, saved, err = cli("import", LAB / "migration-target.json", LAB.parent / "switching/responses", "--out", target)
        if (rc, err.startswith("Device "), saved.get("parsed")) != (0, True, 2):
            raise AssertionError((rc, err, saved))
        raw = (LAB / "migration-source/nexus-local/mac.txt").read_bytes()
        rows = raw.splitlines(keepends=True)
        last = rows[-1]
        twin = last.replace(b"Eth1/17", b"Eth1/18")
        def dynamic(count):
            return b"".join(last.replace(b"Eth1/17", f"Eth1/{i}".encode("ascii"))
                            for i in range(17, 17 + count))

        header = b"".join(rows[:-1])
        mac = last.split()[2]
        gateway = b"G 20 " + mac + b" static - F F sup-eth1(R)\n"
        static = b"* 381 " + mac + b" static - F F Eth1/23\n"
        discard = b"* 381 " + mac + b" static - F F Drop\n"
        foreign = last.replace(b"* 381 ", b"* 20 ").replace(b"Eth1/17", b"Eth1/24")
        cases = {
            "competing": raw + twin,
            "reversed": b"".join(rows[:-1]) + twin + last,
            "duplicate": raw + last,
            "other_vlan": raw + twin.replace(b"* 381 ", b"* 20 "),
            "missing": None,
            "bounded": header + dynamic(9),
            "eight_mixed": header + dynamic(6) + gateway + static,
            "eight_dynamic": header + dynamic(8),
            "nine_mixed": header + dynamic(6) + gateway + static + discard + foreign,
            "above_raw_bound": header + dynamic(257),
        }
        cls.projects = {}
        cls.hashes = {}
        for name, body in cases.items():
            fixtures = cls.root / f"{name} fictional inputs"
            shutil.copytree(LAB / "migration-source", fixtures)
            mac_path = fixtures / "nexus-local/mac.txt"
            if body is None:
                mac_path.unlink()
            else:
                mac_path.write_bytes(body)
                cls.hashes[name] = digest(body)
            source = cls.root / f"{name} saved Nexus"
            rc, parsed, _ = cli("import", LAB / "migration-source.json", fixtures, "--out", source)
            if (rc, parsed.get("parsed")) != ((2, 3) if body is None else (0, 4)):
                raise AssertionError((name, rc, parsed))
            manifest = read_json(LAB / "migration-plan-template.json")
            manifest.update(source_snapshot_sha256=parsed["sha256"], target_snapshot_sha256=saved["sha256"],
                            rows=manifest["rows"][:1])
            plan = cls.root / f"{name} reviewed plan.json"
            plan.write_bytes(encode(manifest))
            archive = cls.root / f"{name} original worksheet.zip"
            rc, exported, err = cli("migration-project", "export", source, target, plan,
                                    "--source-expected", parsed["sha256"], "--target-expected", saved["sha256"],
                                    "--expected-plan", digest(plan.read_bytes()), "--out", archive)
            if (rc, err) != (0, ""):
                raise AssertionError((name, rc, err))
            opened = cls.root / f"{name} reopened"
            rc, report, err = cli("migration-project", "reopen", archive,
                                  "--expected-archive", exported["archive_sha256"], "--out", opened)
            if (rc, err, report.get("integrity")) != (0, "", "verified"):
                raise AssertionError((name, rc, err, report))
            cls.projects[name] = opened, report["index_sha256"]

    def explain(self, folder, pin, *extra, row="CABLE-LAB-01"):
        return cli("migration-project", "explain-held", folder, "--expected-index", pin, "--row", row, *extra)

    def test_distinct_current_saved_rows_and_reversed_order_keep_exact_raw_pointers(self):
        for name, expected in (("competing", ["Eth1/17", "Eth1/18"]), ("reversed", ["Eth1/18", "Eth1/17"])):
            with self.subTest(name=name):
                folder, pin = self.projects[name]
                before = _fingerprint(folder)
                rc, result, err = self.explain(folder, pin)
                self.assertEqual((rc, err), (2, ""))
                self.assertEqual(result["inspection_status"], "competing_saved_learned_labels")
                self.assertEqual(result["worksheet_row_status"], "needs_review")
                self.assertEqual(result["recorded_source_arp_context"], "default")
                self.assertEqual(result["raw_fdb_audit_match_count"], 2)
                self.assertEqual(result["anchors"]["project_index_sha256"], pin)
                arp, *fdb = result["witnesses"]
                self.assertEqual((arp["dataset"], arp["device_number"], arp["result_number"],
                                  arp["native_row"], arp["physical_line"]), ("arp", 1, 3, 1, 4))
                for ordinal, (witness, label) in enumerate(zip(fdb, expected, strict=True), 1):
                    self.assertEqual((witness["dataset"], witness["device_number"], witness["result_number"],
                                      witness["native_row"], witness["physical_line"], witness["saved_learned_label"]),
                                     ("mac", 1, 4, ordinal, ordinal + 2, label))
                    self.assertEqual(witness["sha256"], self.hashes[name])
                    self.assertEqual(digest((folder / witness["source_member"]).read_bytes()), witness["sha256"])
                self.assertEqual(_fingerprint(folder), before)

    def test_duplicates_foreign_vlan_and_missing_saved_result_not_promoted(self):
        for name, code, status in (("duplicate", 2, "repeated_saved_learned_label"),
                                   ("other_vlan", 0, "not_this_endpoint_hold"),
                                   ("missing", 2, "not_this_endpoint_hold")):
            with self.subTest(name=name):
                rc, result, err = self.explain(*self.projects[name])
                self.assertEqual((rc, err, result["inspection_status"]), (code, "", status))
                labels = [w["saved_learned_label"] for w in result["witnesses"] if w["dataset"] == "mac"]
                self.assertEqual(labels, ["Eth1/17", "Eth1/17"] if name == "duplicate" else [])

    def test_move_replay_renders_same_data_and_preserves_old_receipt(self):
        with TemporaryDirectory(prefix="Second worksheet location ") as tmp:
            out = Path(tmp)
            source, pin = self.projects["competing"]
            copied = out / "Read first"
            shutil.copytree(source, copied)
            before = _fingerprint(copied)
            old = read_json(copied / "worksheet/receipt.json")
            self.assertEqual(old["rows"][0]["source_endpoint"]["locators"], [])
            one, two = out / "one.csv", out / "two.csv"
            html = out / "evidence.html"
            self.assertEqual(self.explain(copied, pin, "--csv", one)[0], 2)
            folder = copied.rename(out / "Moved worksheet")
            rc, fields, _ = self.explain(folder, pin, "--csv", two)
            self.assertEqual(rc, 2)
            self.assertEqual(self.explain(folder, pin, "--report", html)[1], fields)
            self.assertEqual(one.read_bytes(), two.read_bytes())
            with one.open(encoding="utf-8-sig", newline="") as handle:
                rows = list(DictReader(handle))
            self.assertEqual([r["Physical line"] for r in rows], ["4", "3", "4"])
            self.assertEqual([r["Saved learned label"] for r in rows], ["", "Eth1/17", "Eth1/18"])
            for text in (two.read_text(encoding="utf-8-sig"), html.read_text(encoding="utf-8")):
                self.assertNotIn("198.51.100.82", text)
                self.assertNotIn("0200.00fe.0082", text)
                self.assertIn(self.hashes["competing"], text)
            self.assertEqual(cli("migration-project", "verify", folder, "--expected-index", pin)[0], 0)
            self.assertEqual(_fingerprint(folder), before)

    def test_bounded_or_missing_explanation_preserves_declared_scope_state_and_count(self):
        for name, count, status in (
            ("bounded", 9, "witness_limit"), ("missing", None, "not_this_endpoint_hold")
        ):
            with self.subTest(name=name), TemporaryDirectory(prefix="Typed scope evidence exports ") as tmp:
                out = Path(tmp)
                csv_file, html_file = out / "held.csv", out / "held.html"
                rc, view, err = self.explain(*self.projects[name], "--csv", csv_file)
                self.assertEqual((rc, err, view["inspection_status"]), (2, "", status))
                self.assertEqual(view["raw_fdb_audit_match_count"], count)
                self.assertEqual(view["row"]["declared_source_l2_scope"], "lab-source-rack")
                self.assertEqual(view["recorded_source_arp_context"], None)
                self.assertEqual(view["witnesses"], [])
                self.assertEqual(self.explain(*self.projects[name], "--report", html_file)[1], view)
                with csv_file.open(encoding="utf-8-sig", newline="") as handle:
                    item, = list(DictReader(handle))
                self.assertEqual((item["Evidence kind"], item["Evidence schema"]),
                                 ("saved_migration_held_row", "1"))
                self.assertEqual(item["Declared source port"], "Eth1/17")
                self.assertEqual(item["Declared source L2 scope"], "lab-source-rack")
                self.assertEqual(item["Source endpoint status"], "needs_review")
                self.assertEqual(item["Raw FDB audit matches"], "" if count is None else str(count))
                self.assertEqual(item["Recorded ARP context"], "")
                html = html_file.read_text()
                self.assertIn("Evidence kind <code>saved_migration_held_row</code>, schema 1.", html)
                self.assertIn("L2 scope lab-source-rack", html)
                self.assertIn("Printed ARP context: Not recorded", html)
                self.assertIn("Source endpoint status: needs review", html)
                self.assertIn(f"Raw FDB audit matches: {count if count is not None else 'Not recorded'}", html)
                self.assertIn("not proof of site identity", html)

    def test_raw_audit_count_does_not_qualify_gateway_static_or_other_vlan(self):
        for name, expected in (
            ("eight_dynamic", (8, 8, 0, 0, 8, 9, "mac_multiple_matches", "competing_saved_learned_labels")),
            ("eight_mixed", (8, 8, 1, 1, 8, 0, "mac_multiple_matches", "witnesses_unavailable")),
            ("nine_mixed", (10, 9, 1, 2, 9, 0, "mac_multiple_matches", "witness_limit")),
            ("above_raw_bound", (257, 257, 0, 0, None, 0, "mac_witness_limit", "not_this_endpoint_hold")),
        ):
            native, hits, gateway, static, report_count, locators, reason, state = expected
            with self.subTest(name=name), TemporaryDirectory(prefix="Raw audit count display ") as tmp:
                folder, index = self.projects[name]
                before = _fingerprint(folder)
                html, csv = Path(tmp) / "held.html", Path(tmp) / "held.csv"
                code, result, err = self.explain(folder, index, "--report", html)
                self.assertEqual((code, err, result["source_endpoint_reason"], result["inspection_status"]),
                                 (2, "", reason, state))
                self.assertEqual((result["raw_fdb_audit_match_count"], len(result["witnesses"])),
                                 (report_count, locators))
                self.assertNotIn("matching_fdb_rows", result)
                self.assertEqual(result["recorded_source_arp_context"], "default" if locators else None)
                self.assertEqual(self.explain(folder, index, "--csv", csv)[1], result)
                for output in (html.read_text(encoding="utf-8"), csv.read_text(encoding="utf-8-sig")):
                    self.assertIn("Raw FDB audit matches", output)
                    self.assertIn("This is not a count of qualified locators.", output)
                    self.assertNotIn("Matching saved FDB rows", output)
                    if not locators:
                        self.assertNotIn("sup-eth1(R)", output)
                        self.assertNotIn("Eth1/23", output)

                source = folder / "source"
                saved = verify(source, expected=result["anchors"]["source_snapshot_sha256"])
                exact = explain_saved_vendor_endpoint(source, saved, "nexus-local", "198.51.100.82",
                                                       381, vrf="default")["raw_audit"]["mac"]
                self.assertEqual((exact["raw_count"], exact["parsed_count"], exact["match_count"]),
                                 (native, native, hits))
                self.assertEqual(exact["truncated"], native > 256)
                for cause, expected_count in (("gateway_mac", gateway), ("not_dynamic", static)):
                    self.assertEqual(sum(item["reason"] == cause for item in exact["witnesses"]), expected_count)
                if gateway:
                    found = [item for item in exact["witnesses"] if item["reason"] == "gateway_mac"]
                    self.assertEqual([item["vlan"] for item in found], [20])
                if locators:
                    self.assertEqual(
                        [w["native_row"] for w in result["witnesses"] if w["dataset"] == "mac"], list(range(1, 9))
                    )
                self.assertEqual(_fingerprint(folder), before)

    def test_wrong_exact_pin_absent_row_corrupt_raw_and_unsafe_outputs(self):
        with TemporaryDirectory(prefix="Rejected held row projections ") as tmp:
            out = Path(tmp)
            source, pin = self.projects["competing"]
            folder = out / "Replayed copy"
            shutil.copytree(source, folder)
            keep = out / "Existing output.csv"
            keep.write_bytes(b"preserve")
            self.assertEqual(self.explain(folder, pin, "--csv", keep)[0], 1)
            self.assertEqual(keep.read_bytes(), b"preserve")
            inside = folder / "unauthorized.csv"
            self.assertEqual(self.explain(folder, pin, "--csv", inside)[0], 1)
            self.assertFalse(inside.exists())
            report = out / "not written.html"
            sibling = self.projects["reversed"][1]
            self.assertEqual(self.explain(folder, sibling, "--report", report)[0], 1)
            self.assertEqual(self.explain(folder, pin, "--report", report, row="CABLE-LAB-99")[0], 1)
            fdb = folder / "source/raw/0-mac.bin"
            original = fdb.read_bytes()
            altered = original.replace(b"Eth1/18", b"Eth1/19")
            self.assertEqual(len(original), len(altered))
            self.assertNotEqual(original, altered)
            fdb.write_bytes(altered)
            self.assertEqual(self.explain(folder, pin, "--report", report)[0], 1)
            self.assertFalse(report.exists())
