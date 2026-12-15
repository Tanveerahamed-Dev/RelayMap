"""One log's earlier accepted observations, in physical event order.

Each instance lives for one device only. Receipts hold raw parsed values
in memory. Only explicit proofs from the validators enter masked reports.
"""

import re

from . import (
    ios_health,
    recorded_cef,
    recorded_mpls,
    recorded_multicast,
    recorded_outcomes,
    recorded_scoped_cef,
    recorded_stp,
    recorded_tree,
    recorded_vrf,
)
from .archive_reader import ensure


def scope_for(family, name):
    """Return only an explicitly supported recorded scope. Never build a request."""
    return recorded_vrf.identify(family, name) or recorded_scoped_cef.identify(
        family, name
    )


def _retain(receipts, new):
    # A second qualifying prior makes the source ambiguous. No need to
    # retain an unbounded list of full tables for a repeated operation.
    if len(receipts) < 2:
        receipts.append(new)


class Earlier:
    def __init__(self, device):
        self.family = device["family"]
        self.profile = device["profile"]
        self.inventory = []
        self.routes = []
        self.named = {}
        self.cef = []
        self.peers = None
        self.trees = {}

    def scoped(self, capture, event):
        selection = scope_for(self.family, capture.name)
        ensure(
            selection and selection.dataset == capture.dataset, "invalid recorded scope"
        )
        if selection.dataset == recorded_scoped_cef.DATASET:
            return recorded_scoped_cef.validate(
                self.profile,
                selection,
                capture.body,
                event,
                tuple(self.inventory),
                tuple(self.named.get(selection.scope_key, ())),
                tuple(self.routes),
            )
        return recorded_vrf.validate(
            self.profile, selection, capture.body, tuple(self.inventory)
        )

    def recover(self, capture, record, reason):
        if (
            capture.dataset == "cef_detail"
            and capture.match == "recorded"
            and recorded_cef.identify(self.family, capture.name)
        ):
            rows, receipt = recorded_cef.qualified(
                self.profile, capture.body, reason, record["event"], tuple(self.routes)
            )
            if receipt:
                record["route_check"] = receipt
            return rows
        return recorded_outcomes.recover(self.profile, capture, reason)

    def confirm(self, capture, record, rows):
        event = record["event"]
        try:
            if capture.dataset == recorded_multicast.INTERFACES:
                # The peer table must also immediately precede this event.
                record["peer_check"] = recorded_multicast.confirm_interfaces(
                    capture.body, rows, event, self.peers
                )
            elif capture.dataset == recorded_mpls.DATASET:
                prior = self.cef[0] if len(self.cef) == 1 else None
                record["cef_check"] = recorded_mpls.confirm_cef(
                    capture.body, rows, event, prior
                )
        except ValueError as exc:
            reason = str(exc)
            return (
                reason
                if re.fullmatch(r"(?:pim|cef|mpls)_[a-z_]{1,55}", reason)
                else "prior_evidence_mismatch"
            )
        return None

    def update(self, capture, record, rows, details):
        """Call once after final status, including failed delivery and malformed frames."""
        if self.profile != ios_health.PROFILE:
            return
        dataset = capture.dataset
        good = record["status"] == "parsed"
        if dataset in (recorded_tree.DATASET, recorded_stp.DATASET):
            # All attempts matter. Do not choose between competing readings.
            self.trees[dataset] = (
                (record, rows) if good and dataset not in self.trees else None
            )
            return
        if dataset not in ("vrfs", "routes", "cef_detail", recorded_multicast.PEERS):
            return
        scoped = capture.match == "scoped_recording"
        receipt = None
        if good:
            receipt = {
                "event": record["event"],
                "rows": rows,
                "rows_sha256": record["rows_sha256"],
            }
        if dataset == "vrfs":
            self.named.clear()
            if good:
                _retain(self.inventory, receipt)
            else:
                self.inventory.clear()
        elif dataset == recorded_multicast.PEERS:
            self.peers = receipt
        elif dataset == "routes" and scoped:
            # Resolve the name again even on missing echoes and failed delivery.
            # A failed attempt invalidates only prior evidence in that scope.
            key = scope_for(self.family, capture.name).scope_key
            if good:
                ensure(key == record["scope"]["scope_key"], "invalid recorded scope")
                receipt["scope"] = record["scope"]
                _retain(self.named.setdefault(key, []), receipt)
            else:
                self.named.pop(key, None)
        elif dataset == "routes":
            if good:
                _retain(self.routes, receipt)
            else:
                self.routes.clear()
        elif dataset == "cef_detail" and not scoped:
            if good and "route_check" in record:
                receipt.update(notes=details, context_sha256=record["context_sha256"])
                _retain(self.cef, receipt)
            else:
                self.cef.clear()

    def finish(self, device):
        """Compare independently parsed displays. Neither authorizes the other."""
        detail = self.trees.get(recorded_tree.DATASET)
        summary = self.trees.get(recorded_stp.DATASET)
        if detail and summary:
            device["tree_check"] = {
                "detail_event": detail[0]["event"],
                "detail_sha256": detail[0]["rows_sha256"],
                "summary_event": summary[0]["event"],
                "summary_sha256": summary[0]["rows_sha256"],
                **recorded_tree.compare_summary(detail[1], summary[1]),
            }
