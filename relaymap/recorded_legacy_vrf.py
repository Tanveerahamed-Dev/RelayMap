"""Read a three-column IOS VRF inventory and identify three legacy archive roles.

This is an offline reader. No command is expanded for execution. The caller
must confine abbreviated requests to supported legacy logs, and keep these
rows separate from the detailed VRF reader. See docs/recorded-legacy-vrf.md.
"""

import re

from . import recorded_vrf
from .archive_reader import MAX_LINE, sha

DATASET = "vrf_membership"
COLUMNS = ("vrf", "rd", "interfaces")
_FULL = "108b39e407ad973e3b5d1e519f7d672afbf74a9f7110b4121960591c8af6d82d"
_SHORT = "cbfc7f369d973b3a9478eded17aa04ffd35a4a258faa056887ed732f933cd070"
# Byte counts on either side of the name, before the filter. Hash both
# components with a NUL separator. The name cannot contain a separator.
_FORMS = (
    ("arp", 11, 1, "0a1429ed8a8b0546d896619b28143fcdfe624231527cc59c71f9b6ff33ea1856"),
    (
        "route_summary",
        12,
        6,
        "44af7b55ff4014528542529db391ec0b2f18bea918734c2a6eda2f851571bdea",
    ),
    (
        "routes",
        12,
        0,
        "40938742ce34d38f9f89c84913524dd02c0bb078b1b07affcb4ecc8da22d5cea",
    ),
)
_HEADERS = {
    "  Name                             Default RD            Interfaces": 57,
    "  Name                             Default RD          Interfaces": 55,
}
_NUM = r"(?:0|[1-9][0-9]{0,9})"
_RD = re.compile(rf"({_NUM}):({_NUM})")
_MEMBER = re.compile(rf"(?:(?:Et|Gi){_NUM}/{_NUM}(?:\.{_NUM})?|(?:Lo|Tu|BD){_NUM})")


def _digest(name):
    if type(name) is str and 0 < len(name) <= 80 and name.isascii():
        return sha(name.encode("ascii"))
    return None


def abbreviated(family, name):
    return family == "cisco@ios" and _digest(name) == _SHORT


def identify(family, name):
    return (
        family in ("cisco@ios", "cisco@ios-xe") and _digest(name) == _FULL
    ) or abbreviated(family, name)


def scoped(family, name):
    """Identify only a complete, separately observed short form on IOS."""
    if (
        family != "cisco@ios"
        or type(name) is not str
        or not 8 < len(name) <= 80
        or not recorded_vrf.has_filter(name)
    ):
        return None
    saved = name[:-8]
    candidates = []
    for role, begin, tail, expected in _FORMS:
        end = len(saved) - tail
        if end <= begin:
            continue
        signature = sha((saved[:begin] + "\0" + saved[end:]).encode("ascii"))
        scope = saved[begin:end]
        if signature == expected and recorded_vrf._valid_scope(scope):
            candidates.append(recorded_vrf.Selection(role, scope))
    return candidates[0] if len(candidates) == 1 else None


def _need(flag, code="incomplete_vrf_membership"):
    if not flag:
        raise ValueError(code)


def _member(name, seen):
    _need(_MEMBER.fullmatch(name), "invalid_vrf_member")
    _need(all(int(n) < 2**32 for n in re.findall("[0-9]+", name)))
    _need(not name.endswith(".0"))
    _need(name not in seen, "ambiguous_vrf_member")
    seen.add(name)
    return name


def _identity(name, rd, seen):
    _need(type(name) is str and type(rd) is str, "invalid_vrf_member")
    _need(name == "Default" or recorded_vrf._valid_scope(name), "invalid_vrf_member")
    _need(name.casefold() not in seen, "ambiguous_vrf_member")
    seen.add(name.casefold())
    if rd != "<not set>":
        value = _RD.fullmatch(rd)
        _need(
            value and all(int(x) < 2**16 for x in value.groups()),
            "invalid_vrf_distinguisher",
        )


def _read(body):
    _need(type(body) is bytes and len(body) <= MAX_LINE, "response_limit")
    _need(body.strip(b" \r\n"), "empty_output")
    content = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", content), "unsupported_control")
    lines = content.decode("ascii").strip("\n").split("\n")
    _need(1 < len(lines) <= 65536 and all(len(s) <= 4096 for s in lines))
    column = _HEADERS.get(lines[0])
    _need(column, "unconfirmed_vrf_heading")
    rows = []
    names = set()
    owners = set()
    for line in lines[1:]:
        _need(len(line) >= column)
        leading = line[:column]
        port = line[column:]
        if not leading.strip():
            _need(rows and rows[-1]["interfaces"] and port)
            rows[-1]["interfaces"].append(_member(port, owners))
            continue
        name = line[2:35].rstrip()
        rd = line[35:column].rstrip()
        _identity(name, rd, names)
        _need(leading == "  " + name.ljust(33) + rd.ljust(column - 35))
        # A blank interface cell must still be physically present. Never
        # infer an address family, a protocol or a new target from the line.
        _need(port or rd == "<not set>")
        members = [_member(port, owners)] if port else []
        rows.append(dict(zip(COLUMNS, (name, rd, members), strict=True)))
    _need(rows)
    return rows


def _earlier(event, selection, prior, context):
    _need(type(event) is int and event > 1)
    table = recorded_vrf._inventory(prior, selection.scope, context)
    _need(set(prior[0]) == {"event", "rows", "rows_sha256"})
    _need(context["inventory_event"] < event, "vrf_inventory_order")
    names, ports = set(), set()
    _need(len(table) <= 65536)
    for row in table:
        _need(type(row) is dict and row.keys() == set(COLUMNS))
        _identity(row["vrf"], row["rd"], names)
        _need(
            type(row["interfaces"]) is list
            and (row["interfaces"] or row["rd"] == "<not set>")
        )
        for label in row["interfaces"]:
            _need(type(label) is str)
            _member(label, ports)
    _need(
        table[context["inventory_row"] - 1]["interfaces"], "vrf_membership_unobserved"
    )


def validate(profile, selection, body, event, prior):
    """The caller binds this short request and compact receipt to one legacy log."""
    held = {
        "scope_key": None,
        "basis": "unconfirmed",
        "inventory_event": None,
        "inventory_row": None,
        "inventory_sha256": None,
        "linked_rows": 0,
        "abbreviation_rows": 0,
    }
    if (
        profile != "cisco_ios"
        or type(selection) is not recorded_vrf.Selection
        or selection.dataset not in ("arp", "routes", "route_summary")
        or not recorded_vrf._valid_scope(selection.scope)
        or type(body) is not bytes
        or len(body) > MAX_LINE
    ):
        return None, held, "invalid_recorded_scope"
    held["scope_key"] = selection.scope_key
    if b"\r\r\r\n" in body:
        return None, held, "unsupported_control"
    try:
        _earlier(event, selection, prior, {})
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        RecursionError,
        OverflowError,
    ) as exc:
        reason = str(exc)
        if reason not in {
            "vrf_inventory_unavailable",
            "vrf_inventory_ambiguous",
            "vrf_inventory_digest",
            "vrf_inventory_order",
            "vrf_membership_unobserved",
            "vrf_not_observed",
            "vrf_ambiguous",
            "vrf_spelling_mismatch",
        }:
            reason = "vrf_inventory_invalid"
        return None, held, reason
    return recorded_vrf.validate(profile, selection, body, prior)


def parse(body):
    return _read(body)


def annotations(body, rows):
    _need(rows == _read(body), "vrf_membership_projection_mismatch")
    return [
        {
            "state": "reserved_name"
            if row["vrf"] == "Default"
            else "listed_interfaces"
            if row["interfaces"]
            else "blank_interface_cell"
        }
        for row in rows
    ]
