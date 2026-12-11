"""Offline report boundary tests. Values here are abstract, not device output."""

import base64
import copy
import hashlib
import json
import re
import shutil
import subprocess
import unittest
from html.parser import HTMLParser

from relaymap.report import _GRAPH, _SEARCH, render


class Document(HTMLParser):
    def __init__(self, markup):
        super().__init__()
        self.tags = []
        self.scripts = []
        self.styles = []
        self.policy = ""
        self.active = None
        self.feed(markup)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append((tag, attrs))
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy":
            self.policy = attrs["content"]
        if tag in ("script", "style"):
            self.active = self.scripts if tag == "script" else self.styles
            self.active.append("")

    def handle_data(self, data):
        if self.active is not None:
            self.active[-1] += data

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.active = None


def sample():
    return {
        "id": "example",
        "started": "2000-01-01T00:00:00Z",
        "finished": "2000-01-01T00:00:02Z",
        "devices": [
            {
                "name": "A",
                "host": "192.0.2.1",
                "platform": None,
                "status": "partial",
                "results": [
                    {"dataset": "A", "command": None, "status": "ok", "error": None,
                     "sha256": "a" * 64, "rows": [{"example": ["one", "two"]}]},
                    {"dataset": "B", "command": None, "status": "failed", "error": "test",
                     "sha256": None, "rows": []},
                    {"dataset": "C", "command": None, "status": "skipped", "error": None,
                     "sha256": None, "rows": []},
                ],
            }
        ],
        "links": [
            {"source": "A", "local_port": None, "neighbor": "B", "remote_port": None,
             "protocol": None, "target": None}
        ],
    }


class ReportTest(unittest.TestCase):
    def test_content_round_trip_including_hostile_tags_and_keys(self):
        hostile = '</sCrIpT><img src=x onerror="throw 1"><script><!--\u2028&🚩'
        data = sample()
        data["devices"][0]["name"] = hostile
        data["devices"][0]["results"][0]["rows"] = [{hostile: [hostile, None], "__proto__": hostile}]
        data["devices"][0]["results"][1]["error"] = hostile
        data["links"][0]["neighbor"] = hostile
        markup = render(data)
        doc = Document(markup)
        self.assertEqual(len(doc.scripts), 2)
        self.assertEqual(json.loads(doc.scripts[0]), data)
        self.assertNotIn("<", doc.scripts[0])
        self.assertNotIn("img", {tag for tag, _ in doc.tags})
        self.assertNotRegex(doc.scripts[1], r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(")

    def test_only_projected_metadata_and_parsed_values(self):
        expected = sample()
        data = copy.deepcopy(expected)
        data["raw"] = b"private"
        data["devices"][0]["auth"] = "private"
        data["devices"][0]["results"][0]["raw"] = b"private"
        data["links"][0]["extra"] = "private"
        unchanged = copy.deepcopy(data)
        doc = Document(render(data))
        self.assertEqual(json.loads(doc.scripts[0]), expected)
        self.assertEqual(data, unchanged)

    def test_policy_allows_only_embedded_script_and_style(self):
        doc = Document(render(sample()))
        self.assertEqual(len(doc.styles), 1)
        self.assertIn("default-src 'none'", doc.policy)
        self.assertNotRegex(doc.policy, "unsafe|https?://")
        for kind, content in [("script", doc.scripts[1]), ("style", doc.styles[0])]:
            digest = base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()
            self.assertIn(f"{kind}-src 'sha256-{digest}'", doc.policy)
        for _, attrs in doc.tags:
            self.assertFalse(set(attrs).intersection({"src", "href", "srcset", "action"}))
        self.assertFalse(re.search(r"fetch\(|XMLHttpRequest|WebSocket|sendBeacon", doc.scripts[1]))

    def test_empty_snapshot_and_missing_observations(self):
        data = sample()
        data.update(devices=[], links=[])
        self.assertEqual(json.loads(Document(render(data)).scripts[0]), data)
        self.assertEqual(render(data), render(copy.deepcopy(data)))

    def test_topology_metadata_and_collection_origin(self):
        data = sample()
        data["source"] = "files"
        data["links"][0].update(match="unresolved", address="192.0.2.2")
        doc = Document(render(data))
        self.assertEqual(json.loads(doc.scripts[0]), data)
        ids = {attrs.get("id") for _, attrs in doc.tags}
        self.assertTrue({"origin", "focusDevice", "mapCount", "focusData"} <= ids)

    @unittest.skipUnless(shutil.which("node"), "JavaScript test requires Node.js")
    def test_topology_exact_ports_dedup_and_conflicts(self):
        script = _GRAPH + """
        const assert = require("node:assert/strict");
        const byName = new Map([["A",{}], ["B",{}], ["C",{}]]);
        const x = {source:"A",target:"B",local_port:"p",remote_port:"q",protocol:"LLDP",match:"exact_name"};
        const y = {source:"B",target:"A",local_port:"q",remote_port:"p",protocol:"CDP",match:"management_ip"};
        let links = [x, x, y, y];
        assert.equal(neighborhood("A").length,1);
        assert.equal(neighborhood("C").length,0);
        const [edge] = neighborhood("B");
        assert.equal(edge.local,"q");
        assert.equal(edge.remote,"p");
        assert.equal(edge.peer,"A");
        assert.ok(edge.incoming && edge.outgoing);
        assert.equal(edge.protocols.size,2);
        links = [x, {...y,remote_port:"another-port"}];
        assert.equal(neighborhood("A").length,2);
        links = [{...x,local_port:""}, {...y,remote_port:""}];
        assert.equal(neighborhood("A").length,2);
        links = ["self_reference","conflict","address_conflict","ambiguous","unresolved"].map(match => ({...x,match}));
        assert.equal(neighborhood("B").length,0);
        assert.equal(neighborhood("A").length,5);
        assert.ok(neighborhood("A").every(g => g.peer === null && !g.incoming));
        links = [{...x,target:null,neighbor:"B",address:"192.0.2.11",match:"unresolved"},
                 {...x,target:null,neighbor:"B",address:"192.0.2.12",match:"unresolved"}];
        assert.equal(neighborhood("A").length,2);
        """
        subprocess.run(["node"], input=script.encode(), check=True, timeout=15)

    def test_recovery_warning_and_conflict(self):
        data = sample()
        data["source"] = "recovery"
        data["links"][0]["match"] = "address_conflict"
        markup = render(data)
        doc = Document(markup)
        self.assertEqual(json.loads(doc.scripts[0]), data)
        self.assertIn("original collection was unsealed", markup)
        self.assertIn("Address conflict", doc.scripts[1])
        self.assertIn("Recovered journal", doc.scripts[1])

    @unittest.skipUnless(shutil.which("node"), "JavaScript test requires Node.js")
    def test_search_across_devices_with_paging_and_address_formats(self):
        script = _SEARCH + """
        const assert = require("node:assert/strict");
        const rows = Array.from({length:43}, (_,i) => ({example:'Port-'+i}));
        const devices = [
          {name:'A',results:[
            {dataset:'one',status:'failed',rows:[{example:'private'}]},
            {dataset:'two',status:'ok',rows},
            {dataset:'one',status:'ok',rows:[{example:'192.0.2.11', other:['0200.0000.00af']}]}]},
          {name:'B',results:[
            {dataset:'two',status:'ok',rows:[{example:'192.0.2.1/24'},{example:'02:00:00:00:00:AF'}]},
            {dataset:'one',status:'skipped',rows:[{example:'private'}]}]}
        ];
        const all = fleetRows(devices,'','');
        assert.equal(all.length,46);
        const last = all.slice(40,80);
        assert.equal(last.length,6);
        assert.equal(last[0].position,40);
        assert.equal(last[0].index,1);
        assert.equal(last[5].device.name,'B');
        assert.equal(last[5].position,1);
        assert.equal(fleetRows(devices,'private','').length,0);
        assert.equal(fleetRows(devices,'PORT','').length,43);
        assert.equal(fleetRows(devices,'Port-','one').length,0);
        assert.equal(fleetRows(devices,'192.0.2.1','').length,1);
        for (const q of ['0200.0000.00AF','02:00:00:00:00:af','02-00-00-00-00-af','0200000000af']) {
          assert.equal(fleetRows(devices,q,'').length,2);
          const [hit] = fleetRows(devices,q,'one').slice(0,5);
          assert.equal(hit.device.name,'A');
          assert.equal(hit.index,2);
          assert.equal(hit.position,0);
          assert.deepEqual(hit.fields,[['other',['0200.0000.00af']]]);
        }
        """
        subprocess.run(["node"], input=script.encode(), check=True, timeout=15)

    def test_non_json_values_are_rejected(self):
        data = sample()
        data["devices"][0]["results"][0]["rows"] = [{"example": float("nan")}]
        with self.assertRaises(ValueError):
            render(data)
