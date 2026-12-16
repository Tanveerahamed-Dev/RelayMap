"""Values-only CSV projection of a bounded saved migration worksheet."""

from csv import writer
from io import StringIO

from .migration_worksheet_labels import display_migration_label as _label, display_migration_port as _port


_HEADER = (
    "Plan row ordinal", "Declared plan ID", "Saved evidence state",
    "Source device", "Source status port", "Source switchport field label", "Source VLAN declared", "Source L2 label declared",
    "Source recorded status", "Source recorded port mode", "Source selected VLAN in saved field",
    "Target device", "Target status port", "Target switchport field label", "Target VLAN declared", "Target L2 label declared",
    "Target recorded status", "Target recorded port mode", "Target selected VLAN in saved field",
    "Recorded source learned label", "Source ARP context observed", "Source learned label meaning", "L2 equivalence",
    "Review marks", "Source port status receipt", "Source VLAN field receipt", "Target port status receipt",
    "Target VLAN field receipt", "Source endpoint receipts", "Source saved run SHA-256", "Target saved run SHA-256",
    "Plan file SHA-256", "Canonical plan SHA-256", "Decision boundary",
)
_ENDPOINT_KIND = {
    "selected_trunk_local_learned_label":"Source-local learned trunk label only; not a physical endpoint or cable landing",
    "selected_access_local_learned_label":"Source-local learned label only; direct attachment is not established",
}
_BOUNDARY = "Saved field review only. No cable or landing verified. No authorization to execute a change."


def _cell(value):
    """Keep exported text from becoming an interpreted spreadsheet formula."""
    if value is None:
        return ""
    if type(value) is int:
        return value
    if not isinstance(value,str) or not value.isascii():
        raise ValueError("unexpected worksheet cell")
    # Keep one CSV record per planned row and no spreadsheet controls.
    value = "".join(" " if ord(char) < 32 or ord(char) == 127 else char for char in value)
    return ("'" + value) if value.lstrip().startswith(("=", "+", "-", "@")) else value


def _receipt(frame):
    if not frame:
        return ""
    parts = [str(frame["dataset"]), "role " + frame["basis"]]
    if frame.get("row") is not None:
        parts.append("native row " + str(frame["row"]))
    if frame.get("raw_lines"):
        parts.append("physical " + ", ".join(key.replace("_"," ") + " " + str(value)
                                             for key,value in frame["raw_lines"].items()))
    if frame.get("sha256") is not None:
        parts.append("reply SHA-256 " + frame["sha256"])
    if frame.get("origin_snapshot_sha256") is not None:
        parts.append("earlier snapshot SHA-256 " + frame["origin_snapshot_sha256"])
    return "; ".join(parts)


def _side(side):
    plan, status, member = side["selection"], side["port_status"], side["switchport_membership"]
    s, m = status["value"] or {}, member["value"] or {}
    return (_label(plan["device"]),_port(plan["port"]),_port(plan["switchport"]),plan["vlan"],_label(plan["l2_scope"]),
            s.get("status","Not qualified"),m.get("mode","Not qualified"),m.get("membership","Not qualified"))


def _review_mark(row, item):
    role, code = item["side"], item["code"]
    label = role.replace("_", " ") + ": " + code.replace("_", " ")
    if (code != "saved_port_vlan_fields_disagree" or item.get("effect") != "hold"
            or role not in ("source", "target")):
        return label
    side = row[role]
    port, switchport = side["port_status"], side["switchport_membership"]
    if (side["status"] != "needs_review" or side.get("reason") != code
            or port["state"] != "recorded" or switchport["state"] != "recorded"):
        return label
    status, membership = port["value"] or {}, switchport["value"] or {}
    token, mode = status.get("vlan_id"), membership.get("mode")
    numeric = (type(token) is int and 1 <= token <= 4094
               or isinstance(token, str) and 1 <= len(token) <= 4
               and token.isascii() and token.isdecimal() and 1 <= int(token) <= 4094)
    # The conflict decision belongs to the worksheet. This allowlist only
    # limits which printed tokens can enter the values-only Review marks cell.
    if (status.get("status") != "connected" or not (numeric or token in ("trunk", "routed"))
            or mode not in ("trunk", "access", "static access")):
        return label
    detail = f"port status VLAN token {token}, switchport operational mode {mode}"
    vlan = side["selection"]["vlan"]
    if mode in ("access", "static access") and membership.get("membership") == "listed":
        if type(vlan) is int and 1 <= vlan <= 4094:
            detail += f", selected VLAN {vlan} listed"
    return f"{label} ({detail})"


def render_migration_worksheet_csv(result):
    """Export report rows only; no command text, endpoint addresses, MACs or hidden worksheets."""
    if (not isinstance(result,dict) or result.get("schema") != 1
            or result.get("kind") != "saved_migration_worksheet"
            or not 1 <= len(result.get("rows",())) <= 24 or len(result["rows"]) != result["counts"]["rows"]):
        raise ValueError("use one bounded verified migration worksheet")
    stream=StringIO(newline="")
    csv=writer(stream,lineterminator="\r\n")
    csv.writerow(_HEADER)
    for ordinal,row in enumerate(result["rows"],1):
        source,target,endpoint=row["source"],row["target"],row["source_endpoint"]
        candidate=(endpoint["observed_candidate"] or {}) if endpoint["status"]=="recorded_source_learned_label" else {}
        status={"reviewed_fields_recorded":"Selected saved fields recorded","needs_review":"Needs review"}[row["status"]]
        category=_ENDPOINT_KIND.get(endpoint["local_label_kind"]) if endpoint["status"]=="recorded_source_learned_label" else None
        if category is None:
            category="Not selected" if endpoint["status"]=="not_selected" else "Not qualified"
        reasons="; ".join(_review_mark(row,item) for item in row["review_marks"])
        fields=(ordinal,_label(row["id"]),status,*_side(source),*_side(target),
                _port(candidate.get("port")),_label(candidate.get("arp_context")),category,"Not established",reasons,
                _receipt(source["port_status"]["receipt"]),_receipt(source["switchport_membership"]["receipt"]),
                _receipt(target["port_status"]["receipt"]),_receipt(target["switchport_membership"]["receipt"]),
                " | ".join(_receipt(witness) for witness in endpoint["locators"]),
                result["source"]["sha256"],result["target"]["sha256"],result["plan_file_sha256"],
                result["plan_sha256"],_BOUNDARY)
        assert len(fields)==len(_HEADER)
        csv.writerow(_cell(value) for value in fields)
    # Excel can recognize UTF-8 without consulting locale; all content is plain values.
    return stream.getvalue().encode("utf-8-sig")
