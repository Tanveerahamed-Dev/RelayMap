"""Power-loss simulations at every request boundary in the extended Dashboard sample."""

import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from relaymap.engine import recover, verify
from relaymap.meraki_capture import collect
from relaymap.meraki_input import Responses
from relaymap.meraki_observations import TABLES, observations
from tests.test_meraki_network import DEMO, SCOPE


def main():
    count = 0
    with patch("socket.socket", side_effect=AssertionError("offline only")):
        for n in range(1, 29):
            with tempfile.TemporaryDirectory() as work:
                base = Path(work)
                original, output = base / "interrupted", base / "recovered"
                stop = threading.Event()
                calls = []

                def progress(index, operation, limit=n, event=stop, seen=calls):
                    seen.append(operation)
                    if index == limit:
                        event.set()

                try:
                    collect(
                        SCOPE,
                        Responses(DEMO / "responses"),
                        original,
                        progress=progress,
                        stop=stop,
                    )
                except InterruptedError:
                    pass
                else:
                    raise AssertionError("interruption did not propagate")
                assert len(calls) == n and not (original / "snapshot.sha256").exists()
                report = recover(original, output)
                assert verify(output) == report and report["source"] == "recovery"
                assert report["controller"]["incomplete"]
                events = report["controller"]["requests"]
                assert [r["operation"] for r in events] == calls
                assert [r["ordinal"] for r in events] == list(range(1, n + 1))
                data = observations(report)
                for table in TABLES:
                    for item in data[table]:
                        refs = [
                            item.get(k)
                            for k in (
                                "evidence",
                                "interface_evidence",
                                "config",
                                "telemetry",
                                "membership",
                            )
                        ]
                        for ref in refs:
                            if ref:
                                assert 1 <= ref["request"] <= n
                                if "sha256" in ref:
                                    assert (
                                        ref["sha256"]
                                        == events[ref["request"] - 1]["response_sha256"]
                                    )
                assert (len(data["static_routes"]) == 0) == (n < 6)
                assert (len(data["wireless"]) == 3) == (n >= 27)
                count += len(events)
                print(
                    f"Recovered {n} verified responses, without another request.",
                    flush=True,
                )
    print(f"Verified all 28 prefixes, {count} request receipts checked.")


if __name__ == "__main__":
    main()
