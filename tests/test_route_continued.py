"""Route lookup exit status on verified Files-mode continuation."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap.cli import main
from relaymap.engine import Files, recover, run, verify
from relaymap.inventory import Device


class ContinuedRouteTests(unittest.TestCase):
    def test_cli_route_keeps_carried_rows_without_a_fresh_success(self):
        fixture = Path(__file__).resolve().parents[1] / "examples" / "lab" / "before"
        first = Device("core-01", "192.0.2.1", "cisco_nxos", ("routes",))
        second = Device("border-01", "192.0.2.21", "arista_eos", ("routes",))
        devices = [first, second]

        class StopSecond(Files):
            def collect(self, device, limit, stop):
                if device.name == second.name:
                    raise InterruptedError("fixture stopped before second device")
                yield from super().collect(device, limit, stop)

        def query(folder, device, address="198.51.100.55"):
            with redirect_stdout(io.StringIO()) as stream:
                code = main(["route", str(folder), device.name, address, "--vrf", "default"])
            return code, json.loads(stream.getvalue())

        with tempfile.TemporaryDirectory() as temp, patch(
            "socket.socket", side_effect=AssertionError("offline only")
        ):
            interrupted, recovered, continued, fresh = (
                Path(temp) / name for name in ("interrupted", "recovered", "continued", "fresh")
            )
            with self.assertRaises(InterruptedError):
                run(devices, StopSecond(fixture), interrupted, workers=1)
            recover(interrupted, recovered)
            run(devices, Files(fixture), continued, resume=recovered)
            self.assertEqual(set(verify(continued)["continuation"]["retained"]), {"0"})
            run(devices, Files(fixture), fresh)

            fresh_code, fresh_row = query(fresh, first)
            self.assertEqual((fresh_code, fresh_row["status"]), (0, "matched"))
            self.assertNotIn("basis", fresh_row)
            assigned_code, assigned_row = query(continued, second)
            self.assertEqual((assigned_code, assigned_row["status"]), (0, "matched"))
            self.assertNotIn("basis", assigned_row)
            absent_code, absent_row = query(continued, second, "192.0.2.200")
            self.assertEqual((absent_code, absent_row["status"]), (2, "no_captured_match"))

            carried_code, carried_row = query(continued, first)
            self.assertEqual((carried_code, carried_row["status"]), (2, "matched"))
            self.assertEqual(carried_row["basis"], "continued")
            for field in ("sha256", "dataset", "vrf", "prefix_length", "rows"):
                self.assertEqual(carried_row[field], fresh_row[field], field)
            self.assertTrue(carried_row["rows"])
