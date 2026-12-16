"""An explicit recorded-evidence diagnosis, not a packet simulator."""

from copy import deepcopy
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.diagnostic_request import decode_diagnostic_request, validate_diagnostic_request
from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json
from tests.test_diagnostic_correlations import _capture, _SELECTION
from tests.test_forwarding_path_evidence import _detail
from tests.test_route_evidence import LAB, cli


class DiagnosticEntryTests(TestCase):
    @classmethod
    def setUpClass(cls):
        own = TemporaryDirectory(prefix="RelayMap synthetic path diagnostic ")
        cls.addClassCleanup(own.cleanup)
        cls.master = Path(own.name)
        cls.saved = cls.master/"Eleven offline responses"
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            code, data, err = cli("import", LAB/"diagnostic-network.json", LAB/"diagnostic-network", "--out", cls.saved)
            if (code, data["requested"], data["parsed"]) != (0, 11, 11):
                raise AssertionError(err)
            cls.pin = data["sha256"]
            cls.physical = _capture(cls.master, "exact literal Ethernet sample")
        cls.request = LAB/"diagnostic-request.json"
        cls.acl = LAB/"diagnostic-acl.txt"

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("offline read only")))
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.doc = read_json(self.request)

    def query(self, *, run_folder=None, archive_pin=None, question=None, question_pin=None,
              acl=True, acl_pin=None, extra=()):
        run_folder = run_folder or self.saved
        question = question or self.request
        options = ("--acl-display", self.acl, "--expected-acl", acl_pin or digest(self.acl.read_bytes())) if acl else ()
        return cli("reachability-diagnostic", run_folder, question, "--expected",
                   archive_pin or digest((run_folder/"snapshot.json").read_bytes()),
                   "--expected-request", question_pin or digest(question.read_bytes()), *options, *extra)

    def rewrite(self, manifest):
        target = self.folder/"explicit reviewed scope.json"
        target.write_bytes(encode(manifest))
        return target

    def test_correct_svi_evidence_does_not_validate_a_physical_port_or_delivery(self):
        rc, view, err = self.query()
        self.assertEqual((rc, err, view["status"]), (0, "", "diagnostic_report"))
        self.assertEqual(view["counts"], {"recorded": 4, "held": 1, "not_selected": 0, "modeled_only": 1})
        self.assertEqual(view["snapshot_sha256"], self.pin)
        self.assertEqual(view["request_sha256"], digest(self.request.read_bytes()))
        self.assertEqual({name: v["state"] for name, v in view["layers"].items()}, {
            "forward_rib": "recorded", "return_rib": "held", "forward_fib": "recorded",
            "detailed_lldp": "recorded", "local_port_vlan": "recorded", "acl_model": "modeled_only",
        })
        self.assertEqual([a["status"] for a in view["correlations"]],
                         ["matched_recorded_observations","inconclusive","inconclusive"])
        self.assertEqual(view["layers"]["forward_rib"]["evidence"]["branches"][0]["steps"][0]["interfaces"], ["Vlan10"])
        self.assertEqual(view["layers"]["detailed_lldp"]["evidence"]["edge"]["from_port"], "Eth1/2")
        self.assertEqual(view["layers"]["local_port_vlan"]["evidence"]["printed_fields"]["stp_state"], "BLK")
        acl = view["layers"]["acl_model"]["evidence"]
        self.assertEqual((acl["status"], acl["decision"]["sequence"], acl["decision"]["line"]), ("modeled_deny", 10, 2))
        self.assertTrue(all(token=="not_evaluated" for token in view["unestablished"].values()))
        self.assertNotIn("reachable", view)

    def test_real_single_egress_matches_only_recorded_sources_and_not_return(self):
        _, run_folder, _ = self.physical
        question = self.rewrite({"schema": 1, **_SELECTION})
        code, body, err = self.query(run_folder=run_folder, question=question, acl=False)
        self.assertEqual((code, err, body["layers"]["return_rib"]["state"]), (0, "", "held"))
        self.assertEqual([item["status"] for item in body["correlations"]], ["matched_recorded_observations"]*3)
        self.assertEqual(body["unestablished"]["live_reachability"], "not_evaluated")
        self.assertEqual(body["correlation_source_guard"]["status"], "qualified")
        self.assertGreaterEqual(body["correlation_source_guard"]["owner_bodies_checked"], 1)
        self.assertTrue(all({"role","device","row","sha256"} <= item.keys()
                            for relation in body["correlations"] for item in relation["receipts"]))

    def test_request_and_independent_acl_pins_are_not_interchangeable(self):
        for field in ("archive_pin", "question_pin", "acl_pin"):
            with self.subTest(field=field):
                code, value, reason = self.query(**{field: "0"*64})
                self.assertEqual((code, value), (1, None))
                self.assertIn("digest mismatch", reason)
        self.assertEqual(self.query(acl=False)[:2], (1, None))
        self.doc["acl"]["sequences"] = [10,30]
        rc, view, _ = self.query(question=self.rewrite(self.doc))
        self.assertEqual((rc, view["layers"]["acl_model"]["state"]), (0, "held"))
        self.assertEqual(view["layers"]["forward_fib"]["state"], "recorded")
        self.assertEqual(view["acl_display_sha256"], digest(self.acl.read_bytes()))

    def test_explicit_absences_never_reuse_unselected_scope(self):
        values = {"schema":1,"flow":self.doc["flow"]}
        path = self.rewrite(values)
        self.assertEqual(self.query(question=path)[:2], (1, None))  # extra separate ACL path not authorized by this spec
        rc, view, _ = self.query(question=path, acl=False)
        self.assertEqual((rc, view["counts"]), (0, {"recorded":1,"held":1,"not_selected":4,"modeled_only":0}))
        self.assertEqual([r["status"] for r in view["correlations"]], ["not_selected"]*3)
        values["flow"]["destination"]["device"] = "not-in-this-run"
        _, held, _ = self.query(question=self.rewrite(values), acl=False)
        self.assertEqual(held["layers"]["forward_rib"]["reasons"], ["declared_routing_device_not_in_run"])

    def test_retained_other_device_cannot_promote_relationship(self):
        target = self.folder/"partial source run"
        chosen = inventory(read_json(LAB/"diagnostic-network.json"))
        run(chosen, Files(LAB/"diagnostic-network"), target, refresh=self.saved, selected=("fabric-a",), expected=self.pin)
        code, data, err = self.query(run_folder=target)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(data["layers"]["forward_rib"]["state"], "held")
        self.assertEqual(data["layers"]["forward_fib"]["state"], "held")
        self.assertEqual(data["layers"]["detailed_lldp"]["state"], "held")
        self.assertEqual(data["layers"]["local_port_vlan"]["state"], "recorded")
        self.assertEqual(data["layers"]["acl_model"]["state"], "modeled_only")
        self.assertFalse(any(item["status"]=="matched_recorded_observations" for item in data["correlations"]))

    def test_malformed_question_and_dataset_scope_fail_without_receipt(self):
        normal = validate_diagnostic_request(self.doc)
        self.assertEqual(normal["max_hops"],16)
        for update, expected in (
            ({"max_hops":True}, "hop limit"), ({"flow":{**self.doc["flow"],"protocol":[]}}, "flow protocol"),
            ({"forward_fib":{"fabric-a":"not-a-known-type"}}, "exact fib or cef_detail dataset"),
            ({"port":{**self.doc["port"],"dataset":"stp.20"}}, "stp.N"),
            ({"acl":{"name":"REVIEW-DEMO","sequences":[20,10]}}, "strictly increasing"),
            ({"snapshot_hint":"different"}, "request fields"),
        ):
            with self.subTest(update=update):
                alternate={**deepcopy(self.doc),**update}
                with self.assertRaisesRegex(ValueError, expected):
                    validate_diagnostic_request(alternate)
        with self.assertRaises(ValueError):
            decode_diagnostic_request(b'{"schema":1,"schema":1}')

    def variant(self, label, *, owner_detail=None, edit=None):
        base, _, snapshot = self.physical
        root = self.folder/(label+" raw fixture")
        copytree(base, root)
        devices = list(snapshot["inventory"])
        if owner_detail is not None:
            added = root/"fabric-c"
            added.mkdir()
            (added/"ip_interfaces.txt").write_bytes(owner_detail.encode("ascii"))
            devices.append({"name":"fabric-c","host":"192.0.2.83","platform":"cisco_nxos","datasets":["ip_interfaces"]})
        if edit is not None:
            device, table, prior, changed = edit
            path = root/device/(table+".txt")
            body = path.read_bytes()
            self.assertIn(prior,body)
            path.write_bytes(body.replace(prior,changed,1))
        saved = self.folder/(label+" sealed fixture")
        run(inventory({"devices":devices}),Files(root),saved)
        return saved

    def test_literal_links_require_real_owner_proof_even_without_fib(self):
        same = _detail("192.0.2.9", vrf="default", port="Vlan99", secondary="192.0.2.2")
        different = same.replace('VRF "default"','VRF "BLUE"')
        clean = _detail("192.0.2.9", vrf="default", port="Vlan99")
        hidden = clean.replace("  IP address: 192.0.2.9", "  IP address: 192.0.2.2, IP subnet: 192.0.2.0/24 route-preference: 0, tag: 0\n  IP address: 192.0.2.9")
        covered = (
            ("same scope secondary", same, "raw_owner_conflicting_observation"),
            ("hidden overwritten primary", hidden, "raw_owner_unqualified"),
            ("distinct explicit scope", different, None),
        )
        for label, body, failure in covered:
            with self.subTest(label=label):
                output = self.variant(label, owner_detail=body)
                for chosen in (None, _SELECTION["forward_fib"]):
                    with self.subTest(with_fib=chosen is not None):
                        question = self.rewrite({"schema":1,**_SELECTION,"forward_fib":chosen})
                        rc, view, err = self.query(run_folder=output, question=question, acl=False)
                        self.assertEqual((rc, err), (0, ""))
                        for name in ("forward_rib","detailed_lldp","local_port_vlan"):
                            self.assertEqual(view["layers"][name]["state"], "recorded")
                        evidence = view["correlation_source_guard"]
                        if failure:
                            self.assertEqual(evidence["status"], "inconclusive")
                            self.assertIn(failure, evidence["reasons"])
                            self.assertEqual(view["layers"]["forward_fib"]["state"], "not_selected" if chosen is None else "held")
                            for relation in view["correlations"][1:]:
                                self.assertEqual((relation["status"], relation["reason"], relation["receipts"]),
                                                 ("inconclusive","source_route_or_owner_not_qualified",[]))
                        else:
                            self.assertEqual(evidence["status"], "qualified")
                            self.assertTrue(all(c["status"]=="matched_recorded_observations" for c in view["correlations"][1:]))

    def test_native_route_candidate_is_not_enough_after_raw_count_disagreement(self):
        output=self.variant("raw path count",edit=(
            "fabric-a","routes",b"198.51.100.0/24, ubest/mbest: 1/0",
            b"198.51.100.0/24, ubest/mbest: 2/0",
        ))
        path = self.rewrite({"schema":1,**_SELECTION,"forward_fib":None})
        rc, view, err = self.query(run_folder=output, question=path, acl=False)
        self.assertEqual((rc,err,view["correlation_source_guard"]["status"]), (0,"","inconclusive"))
        self.assertIn("declared_count_mismatch",view["correlation_source_guard"]["reasons"])
        self.assertEqual(view["layers"]["forward_rib"]["state"],"recorded")
        self.assertTrue(all(c["status"]=="inconclusive" for c in view["correlations"][1:]))

    def test_changed_service_port_only_changes_independent_acl_model(self):
        original = self.query()[1]
        self.doc["flow"]["destination_port"] = 80
        code, result, err = self.query(question=self.rewrite(self.doc))
        self.assertEqual((code, err, result["layers"]["acl_model"]["evidence"]["status"]), (0, "", "modeled_permit"))
        self.assertEqual({k:v for k,v in original["layers"].items() if k!="acl_model"},
                         {k:v for k,v in result["layers"].items() if k!="acl_model"})
        self.assertEqual(original["correlations"], result["correlations"])
        self.assertEqual(original["unestablished"], result["unestablished"])
