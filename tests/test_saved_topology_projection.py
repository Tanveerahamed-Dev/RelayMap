"""Offline topology projection of independently verified saved review questions."""

from copy import deepcopy
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run
from relaymap.evidence_review import _bound_review, _build, build_saved_review, verify_saved_review
from relaymap.inventory import inventory, read_json
from relaymap.saved_topology_projection import project_saved_topology


_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_DEMO, _LAB = _EXAMPLES / "demo", _EXAMPLES / "lab"


def _question(key, kind, source, target, **options):
    return {"id": key, "kind": kind, "source": source, "target": target, **options}


_MIXED = (
    _question("floor-to-core", "lldp_pair", "floor-02", "core-01"),
    _question("core-to-floor", "lldp_pair", "core-01", "floor-02"),
    _question("same-question-again", "lldp_pair", "floor-02", "core-01"),
    _question("island-cdp", "cdp_pair", "island-west", "island-east"),
    _question("legacy-same", "adjacency", "floor-02", "core-01"),
    _question("legacy-chain", "adjacency", "floor-01", "floor-02"),
    _question("cannot-substitute-chain", "lldp_pair", "floor-01", "floor-02"),
    _question("not-in-inventory", "lldp_pair", "not-a-saved-device", "core-01"),
    {"id": "not-a-topology-question", "kind": "facts", "device": "core-01", "table": "addresses"},
)


def _by(questions):
    return {item["id"]: item for item in questions}


def _stored(view, find):
    return next(row for row in view["questions"] if row["request"]["id"] == find)


def _recount(review):
    yes = sum(q["qualification"] == "recorded" for q in review["questions"])
    review["counts"] = {"recorded": yes, "needs_review": len(review["questions"]) - yes}


def _another_selected_observation(review, *, raw_current, held, ident="other-selected-peer", peer="different-literal-core"):
    """Typed structural safety control; not a claim of a replayable raw source."""
    copied = deepcopy(_stored(review, "floor-to-core"))
    copied["request"].update(id=ident, target=peer)
    copied["evidence"].update(target=peer)
    copied["evidence"]["edge"]["to"] = peer
    copied["evidence"]["inputs"][1]["device"] = peer
    for number, side in enumerate(copied["evidence"]["inputs"], 1):
        pin = str(number) * 64
        side["receipt"]["sha256"] = pin
        side["table_receipt"]["sha256"] = pin
        side["observation"] += 100
    held_directions = ("reverse",) if raw_current else ("forward", "reverse")
    if held:
        copied["qualification"] = "needs_review"
        copied["evidence"].update(status="inconclusive", reason="not_all_detailed_port_sources_qualified",
                                  evidence_gaps=[{"direction": "reverse", "reason": "saved_detail_withheld"}])
        for side in copied["evidence"]["inputs"]:
            if side["direction"] in held_directions:
                side.update(status="inconclusive", reason="saved_detail_withheld",
                            raw_audit={"status": "unqualified", "reason": "saved_detail_withheld", "witness": None})
    review["questions"].append(copied)
    _recount(review)


class SavedTopologyProjectionTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("local saved evidence only")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no discovery or commands")))
        cls.root = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.raw = cls.root / "fictional mixed LLDP and IOS CDP"
        copytree(_DEMO / "responses", cls.raw)
        copytree(_LAB / "cdp-pair", cls.raw, dirs_exist_ok=True)
        descriptions = [*read_json(_DEMO / "inventory.json")["devices"], *read_json(_LAB / "cdp-pair.json")["devices"]]
        cls.fleet = inventory({"devices": descriptions})
        cls.original = cls.root / "mixed verified saved run"
        run(cls.fleet, Files(cls.raw), cls.original)
        cls.mixed = cls.saved("mixed detached review", cls.original, _MIXED)

        cls.refresh = cls.root / "other devices retained exactly"
        run(cls.fleet, Files(cls.raw), cls.refresh, refresh=cls.original, selected=["core-01", "island-west"],
            expected=digest((cls.original / "snapshot.json").read_bytes()))
        cls.older = cls.saved("retained detached review", cls.refresh, _MIXED, before=cls.original)

        one = cls.root / "one sided raw replies"
        copytree(cls.raw, one)
        (one / "floor-02/lldp.txt").unlink()
        lone = cls.root / "one sided run"
        run(cls.fleet, Files(one), lone)
        cls.one_way = cls.saved("one sided detached", lone, (
            _question("native-one-way", "adjacency", "core-01", "floor-02", one_sided=True),
            _question("strict-one-way", "lldp_pair", "core-01", "floor-02"),
        ))

        hidden = cls.root / "local raw parsed-away contradiction"
        copytree(cls.raw, hidden)
        path = hidden / "floor-02/lldp.txt"
        body = path.read_bytes()
        path.write_bytes(body.replace(b"Local Intf: Gi1/0/24", b"Local Intf: Gi1/0/29\nLocal Intf: Gi1/0/24", 1))
        shifted = cls.root / "saved recognized native but raw contradictory"
        run(cls.fleet, Files(hidden), shifted)
        cls.raw_held = cls.saved("one bound native and one raw", shifted, _MIXED)
        cls.legacy_schema = cls.saved("historical schema-one detached", cls.original, (
            _question("old-adjacency", "adjacency", "floor-02", "core-01"),
            _question("other-unselected-edge", "adjacency", "floor-01", "floor-02"),
        ), legacy=True)

    @classmethod
    def saved(cls, name, run_folder, questions, *, before=None, legacy=False):
        planned = cls.root / (name + " request.json")
        planned.write_bytes(encode({"schema": 1, "questions": questions}))
        out = cls.root / (name + " output")
        run_pin = digest((run_folder / "snapshot.json").read_bytes())
        before_pin = digest((before / "snapshot.json").read_bytes()) if before is not None else None
        if legacy:
            view = _build(run_folder, planned.read_bytes(), before,
                          expected=run_pin, before_expected=before_pin, schema=1)
            data, page = _bound_review(view)
            out.mkdir()
            (out / "request.json").write_bytes(planned.read_bytes())
            (out / "review.json").write_bytes(data)
            (out / "index.html").write_bytes(page)
        else:
            build_saved_review(run_folder, planned, out, before=before,
                               expected_run=run_pin, expected_before=before_pin)
        review_file = out / "review.json"
        pin = digest(review_file.read_bytes())
        receipt = verify_saved_review(out, run_folder, before=before, expected_review=pin,
                                      expected_run=run_pin, expected_before=before_pin)
        if not receipt["expected_review_checked"] or not receipt["expected_run_checked"]:
            raise AssertionError("actual detached replay must independently check both inputs")
        return read_json(review_file, 16 << 20), pin, run_folder

    def project(self, saved=None):
        view, pin, _ = saved or self.mixed
        return project_saved_topology(view, review_sha256=pin)

    def model(self, view):
        return project_saved_topology(view, review_sha256=digest(encode(view)))

    def test_exact_raw_mixed_pairs_and_reversed_duplicates_produce_only_two_drawings(self):
        with patch("pathlib.Path.open", side_effect=AssertionError("pure projection must not open files")):
            actual = self.project()
        self.assertEqual((actual["schema"], actual["kind"], actual["status"]),
                         (1, "saved_topology_projection", "drawable_selected_edges"))
        self.assertEqual(actual["counts"], {"questions": 9, "topology_questions": 8, "drawable": 4, "needs_review": 2,
                                          "evidence_only": 2, "not_selected": 1,
                                          "nodes": 4, "drawable_edges": 2, "conflicting_ports": 0})
        self.assertEqual(actual["review_sha256"], self.mixed[1])
        self.assertEqual(actual["run"], self.mixed[0]["run"])
        edges = {edge["protocols"][0]: edge for edge in actual["drawable_edges"]}
        self.assertEqual(edges["LLDP"]["question_ids"], ["core-to-floor", "floor-to-core", "same-question-again"])
        self.assertEqual(edges["CDP"]["question_ids"], ["island-cdp"])
        self.assertEqual([(endpoint["device"], endpoint["port"]) for endpoint in edges["LLDP"]["endpoints"]],
                         [("core-01", "Eth1/2"), ("floor-02", "Gi1/0/24")])
        self.assertEqual([(endpoint["device"], endpoint["port"]) for endpoint in edges["CDP"]["endpoints"]],
                         [("island-east", "GigabitEthernet0/4"), ("island-west", "GigabitEthernet1/0/7")])
        rows = _by(actual["selected_questions"])
        for position, aliases in enumerate((("Gi1/0/24", "Eth1/2"), ("Eth1/2", "Gi1/0/24"))):
            locator = rows["floor-to-core"]["locators"][position]
            self.assertEqual((locator["proof"], locator["local_port"], locator["remote_port"]),
                             ("raw_detailed", *aliases))
            filename = self.raw / locator["device"] / "lldp.txt"
            self.assertEqual(locator["sha256"], digest(filename.read_bytes()))
            self.assertEqual(locator["origin_snapshot"], actual["run"]["id"])
            self.assertEqual(locator["direction"], ("forward", "reverse")[position])
        for locator in rows["island-cdp"]["locators"]:
            self.assertEqual(locator["raw_lines"]["local_line"], locator["raw_lines"]["remote_line"])
            self.assertEqual(locator["raw_lines"]["management_line"], 13)
        self.assertNotIn("192.0.2.", repr(actual))
        self.assertIn("not additional corroboration", actual["statement_scope"])

    def test_legacy_is_evidence_only_and_does_not_leak_other_device_names(self):
        result = self.project()
        rows = _by(result["selected_questions"])
        one = rows["legacy-same"]
        self.assertEqual((one["status"], one["reason"], one["edge_id"], one["observed_edge"]),
                         ("evidence_only", "legacy_adjacency_is_evidence_only", None, None))
        self.assertEqual({p["proof"] for p in one["locators"]}, {"legacy_native"})
        self.assertTrue(all(p["raw_lines"] == {} for p in one["locators"]))
        self.assertEqual(rows["legacy-chain"]["selected_hop_count"], 2)
        self.assertEqual(rows["legacy-chain"]["locators"], [])
        near = rows["cannot-substitute-chain"]
        self.assertEqual((near["status"], near["reason"], near["selected_hop_count"], near["edge_id"]),
                         ("needs_review", "requires_one_exact_selected_edge", 2, None))
        absent = rows["not-in-inventory"]
        self.assertEqual((absent["status"], absent["reason"], absent["edge_id"]),
                         ("needs_review", "unknown_inventory_device", None))
        not_selected = rows["not-a-topology-question"]
        self.assertEqual((not_selected["status"], not_selected["source"], not_selected["target"]),
                         ("not_selected", None, None))
        historic = self.project(self.legacy_schema)
        self.assertEqual((historic["status"], historic["nodes"], historic["drawable_edges"]),
                         ("no_drawable_selected_edges", [], []))
        self.assertTrue(all(row["status"] == "evidence_only" for row in historic["selected_questions"]))

    def test_one_sided_older_and_native_only_never_draw(self):
        older = self.project(self.older)
        self.assertEqual((older["status"], older["counts"]["drawable_edges"]), ("no_drawable_selected_edges", 0))
        self.assertEqual(older["baseline"]["id"], self.mixed[0]["run"]["id"])
        old = _by(older["selected_questions"])
        self.assertIn("link_origin_retained", old["floor-to-core"]["evidence_gaps"])
        self.assertEqual(old["floor-to-core"]["locators"], [])
        legacy = old["legacy-same"]
        self.assertTrue(any(p["basis"] == "retained" and p["origin_snapshot"] == older["baseline"]["id"]
                            for p in legacy["locators"]))
        one = self.project(self.one_way)
        self.assertEqual(one["drawable_edges"], [])
        legacy = _by(one["selected_questions"])["native-one-way"]
        self.assertEqual(legacy["status"], "needs_review")
        self.assertIn("one_sided_observations", legacy["evidence_gaps"])
        self.assertEqual(len(legacy["locators"]), 1)
        shifted = _by(self.project(self.raw_held)["selected_questions"])["floor-to-core"]
        self.assertEqual((shifted["status"], shifted["reason"], shifted["edge_id"]),
                         ("needs_review", "not_all_detailed_port_sources_qualified", None))
        sides = {loc["direction"]: loc for loc in shifted["locators"]}
        self.assertEqual((sides["forward"]["proof"], sides["reverse"]["proof"]), ("native_only", "raw_detailed"))
        self.assertEqual(sides["forward"]["raw_lines"], {})

    def test_one_qualified_conflicting_side_vetoes_current_draws_not_independent_receipts(self):
        changed = deepcopy(self.mixed[0])
        _another_selected_observation(changed, raw_current=True, held=True)
        view = self.model(changed)
        self.assertEqual(view["counts"]["conflicting_ports"], 1)
        self.assertEqual([edge["protocols"] for edge in view["drawable_edges"]], [["CDP"]])
        rows = _by(view["selected_questions"])
        for ident in ("floor-to-core", "core-to-floor", "same-question-again"):
            choice = rows[ident]
            self.assertEqual((choice["status"], choice["reason"], choice["saved_qualification"], choice["edge_id"]),
                             ("needs_review", "conflicting_selected_literal_peer", "recorded", None))
            self.assertEqual(len(choice["locators"]), 2)
            veto, = choice["conflict_witnesses"]
            self.assertEqual((veto["question_id"], veto["direction"], veto["device"], veto["port"], veto["peer"],
                              veto["peer_port"], veto["dataset"], veto["row"], veto["sha256"]),
                             ("other-selected-peer", "forward", "floor-02", "Gi1/0/24", "different-literal-core",
                              "Eth1/2", "lldp", 1, "1" * 64))
        other = rows["other-selected-peer"]
        self.assertEqual(other["reason"], "not_all_detailed_port_sources_qualified")
        self.assertEqual({loc["proof"] for loc in other["locators"]}, {"raw_detailed", "native_only"})
        self.assertTrue(any(w["question_id"] == "floor-to-core" for w in other["conflict_witnesses"]))

    def test_unqualified_native_other_peer_does_not_veto_and_full_conflict_never_draws(self):
        native = deepcopy(self.mixed[0])
        _another_selected_observation(native, raw_current=False, held=True)
        result = self.model(native)
        self.assertEqual((result["counts"]["drawable_edges"], result["counts"]["conflicting_ports"]), (2, 0))
        self.assertEqual(_by(result["selected_questions"])["other-selected-peer"]["conflict_witnesses"], [])
        qualified = deepcopy(self.mixed[0])
        _another_selected_observation(qualified, raw_current=True, held=False)
        result = self.model(qualified)
        self.assertEqual(result["counts"]["drawable_edges"], 1)
        self.assertEqual(_by(result["selected_questions"])["other-selected-peer"]["reason"], "conflicting_selected_literal_peer")

    def test_conflict_witnesses_are_bounded_without_dropping_any_selected_cards(self):
        # This is a closed structural stress control, not a raw switch
        # fixture (a strict single-protocol raw audit would hold duplicates).
        changed = deepcopy(self.mixed[0])
        changed["questions"] = [deepcopy(_stored(changed, "floor-to-core"))]
        for i in range(23):
            _another_selected_observation(changed, raw_current=True, held=True,
                                          ident=f"conflict-{i:02d}", peer=f"lab-peer-{i:02d}")
        result = self.model(changed)
        self.assertEqual((result["counts"]["questions"], result["drawable_edges"], result["nodes"]), (24, [], []))
        self.assertEqual(result["counts"]["conflicting_ports"], 1)
        original = _by(result["selected_questions"])["floor-to-core"]
        self.assertEqual(len(original["conflict_witnesses"]), 16)
        self.assertTrue(original["conflict_witnesses_truncated"])
        self.assertTrue(all(card["locators"] for card in result["selected_questions"]))

    def test_type_position_port_scope_and_digest_corruption_withhold_only_selected_card(self):
        for mutation, reason in (
            (lambda evidence: evidence.update(snapshot="0" * 32), "saved_detailed_pair_anchor_mismatch"),
            (lambda evidence: evidence.update(selected_hop_count=True), "saved_detailed_pair_requires_one_exact_edge"),
            (lambda evidence: evidence["inputs"].reverse(), "saved_detailed_pair_receipts_unbound"),
            (lambda evidence: evidence["inputs"][0]["raw_audit"]["witness"].update(local_line=0),
             "saved_detailed_pair_receipts_unbound"),
            (lambda evidence: evidence["inputs"][0]["table_receipt"].update(sha256="0" * 64),
             "saved_detailed_pair_receipts_unbound"),
            (lambda evidence: evidence["inputs"][0]["raw_audit"].update(raw_count=99),
             "saved_detailed_pair_receipts_unbound"),
            (lambda evidence: evidence["inputs"][0].update(basis="retained", origin_snapshot="2" * 32,
                                                          origin_snapshot_sha256="7" * 64),
             "saved_detailed_pair_receipts_unbound"),
        ):
            with self.subTest(reason=reason):
                changed = deepcopy(self.mixed[0])
                mutation(_stored(changed, "floor-to-core")["evidence"])
                result = self.model(changed)
                row = _by(result["selected_questions"])["floor-to-core"]
                self.assertEqual((row["status"], row["reason"], row["edge_id"]), ("needs_review", reason, None))
                self.assertEqual(result["counts"]["drawable_edges"], 2)  # other exact duplicate still records its own cut
        changed = deepcopy(self.mixed[0])
        evidence = _stored(changed, "island-cdp")["evidence"]
        evidence["inputs"][0]["raw_audit"]["witness"]["management_line"] = 4
        result = self.model(changed)
        self.assertEqual([edge["protocols"] for edge in result["drawable_edges"]], [["LLDP"]])
        self.assertEqual(_by(result["selected_questions"])["island-cdp"]["reason"], "saved_detailed_pair_receipts_unbound")

    def test_closed_questions_and_canonical_pin_while_graph_ids_ignore_question_order(self):
        original, pin, _ = self.mixed
        for bad in ("", "1" * 64, "A" * 64):
            with self.subTest(pin=bad), self.assertRaises(ValueError):
                project_saved_topology(original, review_sha256=bad)
        noncanonical_file = b" " + encode(original)
        with self.assertRaisesRegex(ValueError, "review SHA-256 mismatch"):
            project_saved_topology(original, review_sha256=digest(noncanonical_file))
        for mutation in (
            lambda saved: saved.update(schema=True),
            lambda saved: saved["run"].update(finished="not-a-date"),
            lambda saved: saved["questions"].append(deepcopy(saved["questions"][0])),
            lambda saved: saved["counts"].update(recorded=True),
            lambda saved: saved["questions"][0]["request"].update(unsafe="<markup>"),
            lambda saved: saved["questions"][0]["request"].update(source="a/relative"),
        ):
            changed = deepcopy(original)
            mutation(changed)
            with self.assertRaises(ValueError):
                self.model(changed)
        changed = deepcopy(original)
        changed["questions"].reverse()
        reversed_order = self.model(changed)
        expected = self.project()
        self.assertEqual(reversed_order["drawable_edges"], expected["drawable_edges"])
        self.assertEqual(reversed_order["nodes"], expected["nodes"])
        self.assertEqual([q["id"] for q in reversed_order["selected_questions"]],
                         list(reversed([q["id"] for q in expected["selected_questions"]])))
