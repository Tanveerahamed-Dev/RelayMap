"""A verified saved workspace does not necessarily have passing checks."""
import tempfile
import unittest
from pathlib import Path
from queue import Queue
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

from relaymap import desktop, workspace
from relaymap.engine import Files, run, verify
from relaymap.inventory import Device


class WorkspaceStatusTests(unittest.TestCase):
    def test_moved_workspace_reports_checks_separately_from_full_parse(self):
        fixture = Path(__file__).resolve().parents[1] / "examples" / "lab" / "before"
        device = Device("core-01", "192.0.2.1", "cisco_nxos", ("bgp",))
        rule = {"name": "Core receives a prefix from the border peer",
                "platform": "cisco_nxos", "dataset": "bgp", "column": "state_pfxrcd",
                "test": "at_least", "expect": 1, "where": {"bgp_neigh": "192.0.2.21"}}
        artifacts = ("workspace.json", "evaluations.json", "changes.json", "report.html")
        with tempfile.TemporaryDirectory() as tmp, patch(
            "socket.socket", side_effect=AssertionError("offline only")
        ), patch.object(desktop.webbrowser, "open_new_tab", return_value=False):
            for check, changes in (("pass", {}), ("unknown", {"devices": ["absent-device"]}),
                                   ("fail", {"expect": 10 ** 9})):
                with self.subTest(check=check):
                    folder = Path(tmp) / check
                    folder.mkdir()
                    before, after = folder / "before", folder / "after"
                    for source in (before, after):
                        run([device], Files(fixture), source)
                    receipt = workspace._save(folder, verify(after), verify(before),
                                              {"checks": [{**rule, **changes}]})
                    self.assertEqual((receipt["parsed"], receipt["requested"]), (1, 1))
                    self.assertEqual(receipt["checks"][check], 1)
                    moved = folder.rename(folder.with_name(f"moved-{check}"))
                    originals = {name: (moved / name).read_bytes() for name in artifacts}

                    events, stop = Queue(), Event()
                    desktop.worker(events, stop, existing=moved)
                    pane = SimpleNamespace(events=events, stop=stop, activity_tick=Mock(),
                                           running_path=None, mode=None, gauge=Mock(), finish=Mock(),
                                           refresh_summary=None, controller_summary=None,
                                           manager_summary=None, apic_summary=None,
                                           catalyst_summary=None, ssh_attention=0)
                    desktop.Desktop.poll(pane)
                    expected = "Evidence checked" if check == "pass" else "Review needed"
                    self.assertEqual(pane.finish.call_args.args[0].splitlines()[0],
                                     f"{expected}  ·  1/1 parsed  ·  0 gaps")
                    self.assertEqual(originals, {name: (moved / name).read_bytes()
                                                 for name in artifacts})
