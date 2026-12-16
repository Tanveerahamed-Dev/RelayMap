"""Local topology diagram constraints and evidence-list parity."""

from collections import Counter
from copy import deepcopy
from html.parser import HTMLParser
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, run
from relaymap.inventory import inventory, read_json
from relaymap.saved_topology_report import render_saved_topology

_LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
_RUN = "1" * 32
_OLDER = "2" * 32
_STATES = ("drawable", "evidence_only", "needs_review", "not_selected")
_PRIVATE = "192.0.2.123 SIMSERIAL-92 /private/local/path"


def _loc(kind, direction, names, ports, number):
    left, right = (0, 1) if direction == "forward" else (1, 0)
    common = {"local_line": 19, "remote_line": 20, "name_line": 17}
    if kind == "cdp_pair":
        common.update(remote_line=19, management_line=24)
    else:
        common["address_line"] = 24
    return {"proof": "raw_detailed", "basis": "current", "direction": direction, "device": names[left],
            "peer": names[right], "local_port": ports[left], "remote_port": ports[right],
            "dataset": "cdp" if kind == "cdp_pair" else "lldp", "row": number, "observation": number,
            "raw_lines": common, "sha256": "a" * 64, "origin_snapshot": _RUN, "origin_snapshot_sha256": None,
            "not_requested_raw_payload": _PRIVATE}


def _pair(id_, kind, names, ports, edge, number):
    return {"id": id_, "kind": kind, "source": names[0], "target": names[1],
            "saved_qualification": "recorded", "source_status": "recorded_reciprocal_lldp_detail",
            "status": "drawable", "reason": None, "evidence_gaps": [], "selected_hop_count": 1, "edge_id": edge,
            "observed_edge": {"from": names[0], "from_port": ports[0], "to": names[1], "to_port": ports[1]},
            "locators": [_loc(kind, "forward", names, ports, number),
                         _loc(kind, "reverse", names, ports, number + 1)],
            "locators_truncated": False, "conflict_witnesses": [], "conflict_witnesses_truncated": False}


def _outside():
    return {"id": "not-selection", "kind": "facts", "source": None, "target": None, "status": "not_selected",
            "saved_qualification": "recorded", "source_status": "recorded", "reason": "outside_selected_topology_questions",
            "evidence_gaps": [], "selected_hop_count": None, "observed_edge": None,
            "edge_id": None, "locators": [], "locators_truncated": False,
            "conflict_witnesses": [], "conflict_witnesses_truncated": False, "other_label": _PRIVATE}


def _assemble(questions, edge_defs, *, conflict=0):
    names = sorted({name for _, endpoints, _, _ in edge_defs for name, _ in endpoints})
    nodes = {name: f"node-{i}" for i, name in enumerate(names, 1)}
    edges = [{"id": eid, "endpoints": [{"device": name, "node": nodes[name], "port": port}
                                     for name, port in endpoints], "question_ids": ids, "protocols": protocols}
             for eid, endpoints, ids, protocols in edge_defs]
    counts = Counter(q["status"] for q in questions)
    return {"schema": 1, "kind": "saved_topology_projection", "status": "drawable_selected_edges" if edges
            else "no_drawable_selected_edges", "run": {"id": _RUN, "sha256": "b" * 64, "source": "files"},
            "baseline": {"id": _OLDER, "sha256": "e" * 64, "source": "files"},
            "review_sha256": "c" * 64, "request_sha256": "d" * 64,
            "nodes": [{"id": node, "device": name} for name, node in nodes.items()], "drawable_edges": edges,
            "selected_questions": questions, "counts": {"questions": len(questions),
            "topology_questions": len(questions) - counts["not_selected"], "nodes": len(nodes),
            "drawable_edges": len(edges), "conflicting_ports": conflict, **{key: counts[key] for key in _STATES}},
            "statement_scope": _PRIVATE}


def _model():
    nodes, ports = ("lab-core", "lab-edge"), ("Eth1/2", "Gi1/0/24")
    island, island_ports = ("island-east", "island-west"), ("GigabitEthernet0/1", "GigabitEthernet0/2")
    forward = _pair("paired-lldp", "lldp_pair", nodes, ports, "edge-1", 1)
    reverse = _pair("reversed-lldp", "lldp_pair", nodes[::-1], ports[::-1], "edge-1", 2)
    separate = _pair("paired-cdp", "cdp_pair", island, island_ports, "edge-2", 3)
    held = _pair("held-side", "lldp_pair", ("lab-core", "area-held"), ("Eth1/5", "Eth1/6"), "not-drawn", 5)
    held.update(status="needs_review", reason="one_sided_receipt", edge_id=None, locators=held["locators"][:1])
    earlier = deepcopy(held)
    earlier.update(id="retained-not-current", status="evidence_only", reason="prior_retained_receipt")
    earlier["locators"][0].update(basis="retained", proof="native_only", raw_lines={}, origin_snapshot=_OLDER,
                                  origin_snapshot_sha256="e" * 64)
    conflict = deepcopy(held)
    conflict.update(id="same-port-conflict", status="needs_review", reason="conflicting_selected_literal_peer",
                    conflict_witnesses=[{"question_id": "paired-lldp", "direction": "forward", "device": "lab-core",
                                         "peer": "lab-edge", "port": "Eth1/2", "peer_port": "Gi1/0/24", "dataset": "lldp",
                                         "row": 1, "observation": 1, "sha256": "a" * 64}])
    return _assemble([forward, reverse, separate, held, earlier, conflict, _outside()], [
        ("edge-1", tuple(zip(nodes, ports)), ["paired-lldp", "reversed-lldp"], ["LLDP"]),
        ("edge-2", tuple(zip(island, island_ports)), ["paired-cdp"], ["CDP"]),
    ], conflict=1)


def _card(page, n):
    return page.split(f'id="question-{n}"'.encode(), 1)[1].split(b"</article>", 1)[0]


class _Document(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.feed(page.decode())

    def handle_starttag(self, name, attrs):
        self.tags.append((name, dict(attrs)))


class SavedTopologyReportTests(TestCase):
    def test_only_qualified_reciprocal_edges_have_a_line_and_all_questions_have_internal_targets(self):
        fixture = _model()
        with (patch("builtins.open", side_effect=AssertionError("pure renderer cannot open file")),
              patch("socket.socket", side_effect=AssertionError("offline renderer"))):
            page = render_saved_topology(fixture)
        self.assertEqual(fixture, _model())
        self.assertEqual(page, render_saved_topology(_model()))
        tags = _Document(page).tags
        ids = {a["id"] for _, a in tags if "id" in a}
        graph = [a for tag, a in tags if tag == "a" and "data-edge" in a]
        self.assertEqual([(a["href"], a["tabindex"]) for a in graph],
                         [("#question-1", "0"), ("#question-3", "0")])
        self.assertTrue(all(a.get("aria-label") for a in graph))
        self.assertEqual(sum(tag == "line" for tag, _ in tags), 2)
        self.assertEqual([a.get("fill") for tag, a in tags if tag == "rect" and a.get("class") == "hit"],
                         ["#f7fafb", "#f7fafb"])
        self.assertEqual([f"question-{i}" in ids for i in range(1, 8)], [True] * 7)
        visible = page.split(b'<ol class="question-list">', 1)[1].split(b"</ol>", 1)[0]
        self.assertEqual([f'href="#question-{i}"'.encode() in visible for i in range(1, 8)], [True] * 7)
        self.assertIn(b"same exact saved port pair", _card(page, 1))
        self.assertIn(b'href="#question-2"', _card(page, 1))
        self.assertIn(b"placement is for reading, not physical layout", page)
        self.assertIn(b"Keep it private", page)

    def test_one_sided_retained_conflicting_and_unselected_stay_distinct_and_keep_existing_source_locators(self):
        page = render_saved_topology(_model())
        one, earlier, conflict, unknown = (_card(page, i) for i in (4, 5, 6, 7))
        self.assertIn(b"Only one directional detail", one)
        self.assertIn(b"Physical line: Local port ID", one)
        self.assertIn(b"One-based native result row", one)
        self.assertIn(b"Retained from an earlier run", earlier)
        self.assertIn(b"Earlier origin snapshot SHA-256", earlier)
        self.assertNotIn(b"Physical line:", earlier)
        self.assertIn(b"Conflicting saved source 1", conflict)
        self.assertIn(b"No saved detail locators", unknown)
        self.assertIn(b"Outside selected topology questions", unknown)
        self.assertNotIn(b"drawn", conflict.split(b"Conflicting saved source 1")[1].split(b"</details>")[0])
        for hidden in ("192.0.2.123", "SIMSERIAL-92", "/private/local/path"):
            self.assertNotIn(hidden.encode(), page)

    def test_no_active_references_and_source_pin_or_forged_edge_is_refused(self):
        page = render_saved_topology(_model())
        tags = _Document(page).tags
        ids = {a["id"] for _, a in tags if "id" in a}
        self.assertFalse({tag for tag, _ in tags} & {"script", "iframe", "form", "object", "link", "img", "image"})
        for _, a in tags:
            self.assertNotIn("src", a)
            if "href" in a:
                self.assertTrue(a["href"].startswith("#"))
                self.assertIn(a["href"][1:], ids)
        self.assertIn(b"default-src 'none'", page)
        self.assertIn(b".diagram-scroll", page)
        self.assertIn(b":focus-visible", page)
        for bad in ("pin", "retained", "conflict", "raw_line", "port", "count", "foreign_run", "held",
                    "borrowed_protocol", "duplicate_pair", "contradictory_origin"):
            fixture = _model()
            if bad == "pin":
                fixture["review_sha256"] = _PRIVATE
            elif bad == "retained":
                fixture["selected_questions"][0]["locators"][1]["basis"] = "retained"
            elif bad == "conflict":
                fixture["selected_questions"][0]["conflict_witnesses"] = [{}]
            elif bad == "raw_line":
                fixture["selected_questions"][0]["locators"][1]["raw_lines"] = {}
            elif bad == "port":
                fixture["drawable_edges"][0]["endpoints"][0]["port"] = "PORT-UNKNOWN"
            elif bad == "count":
                fixture["counts"]["drawable_edges"] = 3
            elif bad == "foreign_run":
                fixture["selected_questions"][0]["locators"][1]["origin_snapshot"] = _OLDER
            elif bad == "held":
                fixture["selected_questions"][0]["status"] = "needs_review"
            elif bad == "borrowed_protocol":
                fixture["drawable_edges"][0]["protocols"].append("CDP")
            elif bad == "duplicate_pair":
                extra = deepcopy(fixture["drawable_edges"][0])
                extra["id"] = "second-edge-1"
                extra["question_ids"] = [fixture["drawable_edges"][0]["question_ids"].pop()]
                fixture["selected_questions"][1]["edge_id"] = extra["id"]
                fixture["drawable_edges"].append(extra)
                fixture["counts"]["drawable_edges"] += 1
            elif bad == "contradictory_origin":
                fixture["selected_questions"][0]["locators"][1]["origin_snapshot_sha256"] = "f" * 64
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                render_saved_topology(fixture)

    def test_diagram_limit_or_no_drawn_edges_never_hides_ordered_card_list(self):
        for n, repeated in ((7, False), (9, True)):
            rows, edges = [], []
            for i in range(1, n+1):
                az = ("selected-a", "selected-b") if repeated else (f"lab-a-{i}", f"lab-b-{i}")
                pair = (f"Eth1/{i}", f"Eth2/{i}")
                question, edge = f"selected-q{i}", f"edge-{i}"
                rows.append(_pair(question, "lldp_pair", az, pair, edge, i * 2))
                edges.append((edge, tuple(zip(az, pair)), [question], ["LLDP"]))
            page = render_saved_topology(_assemble(rows, edges))
            self.assertNotIn(b"<svg", page)
            self.assertIn(b"Diagram not drawn", page)
            self.assertIn(f"Q{n} · selected-q{n}".encode(), _card(page, n))
            self.assertEqual(page.count(b'id="question-'), n)
        page = render_saved_topology(_assemble([_outside()], []))
        self.assertIn(b"No diagram", page)
        self.assertIn(b"id=\"question-1\"", page)
        self.assertNotIn(b"<svg", page)

    def test_real_shipped_mixed_review_keeps_duplicate_two_hop_single_side_and_note_distinct(self):
        if (not (_LAB / "topology-review.json").is_file() or find_spec("relaymap.saved_topology_entry") is None
                or find_spec("relaymap.saved_topology_projection") is None):
            self.skipTest("Shipped topology fixture and reviewed projection producer unavailable in this checkout")
        from relaymap.evidence_review import build_saved_review
        from relaymap.saved_topology_entry import build_saved_topology

        with (TemporaryDirectory(prefix="selected saved topology ") as tmp,
              patch("socket.socket", side_effect=AssertionError("only offline saved evidence")),
              patch("subprocess.Popen", side_effect=AssertionError("no executed device commands"))):
            path = Path(tmp)
            saved, review, report = path / "Saved Capture", path / "Detached review", path / "Selected Topology.html"
            run(inventory(read_json(_LAB / "topology-inventory.json")), Files(_LAB / "topology-captures"), saved)
            pin = digest((saved / "snapshot.json").read_bytes())
            build_saved_review(saved, _LAB / "topology-review.json", review, expected_run=pin)
            expected_review = digest((review / "review.json").read_bytes())
            result = build_saved_topology(review, saved, expected_review=expected_review, expected=pin, report=report)
            page = report.read_bytes()
            self.assertEqual(page, render_saved_topology(result))
            reviewed = read_json(_LAB / "topology-review.json")["questions"]
            index = {row["id"]: i for i, row in enumerate(reviewed, 1)}
            self.assertEqual([row["id"] for row in result["selected_questions"]], list(index))
            self.assertEqual((result["counts"]["questions"], result["counts"]["topology_questions"],
                              result["counts"]["drawable"], result["counts"]["nodes"],
                              result["counts"]["drawable_edges"]), (len(index), len(index) - 1, 3, 4, 2))
            self.assertEqual(page.count(b"<line "), 2)
            self.assertIn(b"Gi1/0/24", _card(page, index["selected-lldp"]))
            self.assertIn(b"Eth1/2", _card(page, index["selected-lldp"]))
            self.assertIn(b"CDP", _card(page, index["selected-ios-cdp"]))
            self.assertIn(b"Needs review", _card(page, index["two-hops-held"]))
            if "same-pair-legacy-note" in index:
                self.assertIn(b"Saved evidence only", _card(page, index["same-pair-legacy-note"]))
            self.assertIn(b"one sided", _card(page, index["one-sided-note"]).lower().replace(b"_", b" "))
            self.assertIn(b"Outside selected topology questions", _card(page, index["not-a-topology-question"]))
            self.assertNotIn(str(path).encode(), page)
