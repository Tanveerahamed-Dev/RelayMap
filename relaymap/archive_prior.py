"""One log's earlier accepted observations, in physical event order.

Each instance lives for one device only. Receipts hold raw parsed values
in memory. Only explicit proofs from the validators enter masked reports.
"""

import re

from . import (
    ios_health,
    recorded_advertised,
    recorded_bgp,
    recorded_bgp_summary,
    recorded_cef,
    recorded_legacy_vrf,
    recorded_mpls,
    recorded_multicast,
    recorded_outcomes,
    recorded_scoped_cef,
    recorded_stp,
    recorded_tree,
    recorded_vrf,
)
from .archive_reader import ensure


def scope_for(family, name, *, legacy=False):
    """Recognize complete spellings without constructing a request."""
    standard = recorded_vrf.identify(family, name) or recorded_scoped_cef.identify(
        family, name
    )
    if standard is not None:
        return standard
    if legacy is True:
        return recorded_legacy_vrf.scoped(family, name)
    return None


def _retain(receipts, new):
    # A second qualifying prior makes the source ambiguous. No need to
    # retain an unbounded list of full tables for a repeated operation.
    if len(receipts) < 2:
        receipts.append(new)


class Earlier:
    def __init__(self, device):
        self.family = device["family"]
        self.profile = device["profile"]
        self.legacy = device.get("format") == "legacy"
        self.structured = device.get("format") == "structured"
        self.inventory = []
        self.compact = []
        self.short_routes = {}
        self.routes = []
        self.named = {}
        self.cef = []
        self.peers = None
        self.bgp = None
        self.bgp_details = []
        self.bgp_summary = None
        self.trees = {}

    def scoped(self, capture, event):
        selection = scope_for(self.family, capture.name, legacy=self.legacy)
        ensure(
            selection and selection.dataset == capture.dataset, "invalid recorded scope"
        )
        short = self.legacy and bool(
            recorded_legacy_vrf.scoped(self.family, capture.name)
        )
        cef = selection.dataset == recorded_scoped_cef.DATASET
        compact = short or (self.legacy and cef)
        if compact:
            ensure(capture.frame == "paired_markers", "unconfirmed_boundary")
        inventory = tuple(self.compact if compact else self.inventory)
        if cef:
            tables = self.short_routes if compact else self.named
            result = recorded_scoped_cef.validate(
                self.profile,
                selection,
                capture.body,
                event,
                inventory,
                tuple(tables.get(selection.scope_key, ())),
                tuple(self.routes),
            )
        elif short:
            result = recorded_legacy_vrf.validate(
                self.profile, selection, capture.body, event, inventory
            )
        else:
            result = recorded_vrf.validate(
                self.profile, selection, capture.body, inventory
            )
        rows, proof, error = result
        proof["inventory_kind"] = "compact" if compact else "detail"
        return rows, proof, error

    def advertised(self, capture, event):
        if (
            not self.structured
            or self.profile != ios_health.PROFILE
            or capture.dataset != recorded_advertised.DATASET
            or capture.frame != "echo_prompt"
        ):
            return None, {}, "unconfirmed_boundary"
        selection = recorded_advertised.identify(self.family, capture.name)
        if not selection:
            return None, {}, "bgp_advertised_unconfirmed"
        if len(self.bgp_details) > 1:
            return None, {}, "ambiguous_bgp_detail"
        return recorded_advertised.qualify(
            selection,
            capture.body,
            event,
            self.bgp,
            tuple(self.inventory),
            self.bgp_summary,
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
            if capture.dataset == recorded_bgp_summary.DATASET:
                record["bgp_check"] = recorded_bgp_summary.confirm_detail(
                    capture.body, rows, event, self.bgp
                )
            elif capture.dataset == recorded_multicast.INTERFACES:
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
                if re.fullmatch(
                    r"(?:(?:pim|cef|mpls|bgp)_[a-z_]{1,55}|ambiguous_bgp_detail)",
                    reason,
                )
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
        if dataset not in (
            "vrfs",
            recorded_legacy_vrf.DATASET,
            "routes",
            "cef_detail",
            recorded_bgp.DATASET,
            recorded_bgp_summary.DATASET,
            recorded_multicast.PEERS,
        ):
            return
        scoped = capture.match == "scoped_recording"
        receipt = None
        if good:
            receipt = {
                "event": record["event"],
                "rows": rows,
                "rows_sha256": record["rows_sha256"],
            }
        if dataset == recorded_legacy_vrf.DATASET:
            self.short_routes.clear()
            if good:
                _retain(self.compact, receipt)
            else:
                self.compact.clear()
        elif dataset == "vrfs":
            self.named.clear()
            if good:
                _retain(self.inventory, receipt)
            else:
                self.inventory.clear()
        elif dataset == recorded_multicast.PEERS:
            self.peers = receipt
        elif dataset == recorded_bgp.DATASET:
            # The summary reader checks its immediate predecessor. A later
            # advertisement also needs a unique pair in this device's log.
            self.bgp = receipt
            self.bgp_summary = None
            if good:
                _retain(self.bgp_details, receipt)
            else:
                self.bgp_details.clear()
        elif dataset == recorded_bgp_summary.DATASET:
            self.bgp_summary = None
            if good and len(self.bgp_details) == 1:
                check = record.get("bgp_check", {})
                if (
                    record["event"] == self.bgp["event"] + 1
                    and check.get("detail_event") == self.bgp["event"]
                    and check.get("detail_rows_sha256") == self.bgp["rows_sha256"]
                ):
                    self.bgp_summary = receipt
        elif dataset == "routes" and scoped:
            # Resolve the name again even on missing echoes and failed delivery.
            # A failed attempt invalidates only prior evidence in that scope.
            short = self.legacy and recorded_legacy_vrf.scoped(
                self.family, capture.name
            )
            tables = self.short_routes if short else self.named
            key = scope_for(self.family, capture.name, legacy=self.legacy).scope_key
            if good:
                ensure(key == record["scope"]["scope_key"], "invalid recorded scope")
                receipt["scope"] = record["scope"]
                _retain(tables.setdefault(key, []), receipt)
            else:
                tables.pop(key, None)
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
