"""Local trust and account checks. No device connections or secret prompts."""

from .accounts import groups
from .inventory import inventory, read_file
from .transport import PINS_LIMIT, HostPins, TransportError, _pins, pin_target
from .vendor_api import tls_context

VALID = {"trust_entry_present", "ca_file_loaded", "system_trust_selected", "retained"}


def _tls_check(authorities):
    if authorities is None:
        return "system_trust_selected"
    try:
        tls_context(authorities)
        return "ca_file_loaded"
    except (OSError, ValueError):
        return "invalid_ca_file"


def inspect_local(devices, *, known_hosts=None, ca_file=None, retained=()):
    """Read only explicit files. Real peer identity cannot be established offline."""
    import paramiko

    devices = inventory({"devices": [d.record() for d in devices]})
    if isinstance(known_hosts, bytes) or known_hosts is None:
        material = known_hosts
    else:
        material = read_file(known_hosts, PINS_LIMIT)
    if isinstance(ca_file, bytes) or ca_file is None:
        authorities = ca_file
    else:
        authorities = read_file(ca_file, 4 << 20)
    pins = HostPins(material) if material is not None else None
    tls_state = _tls_check(authorities)
    bindings = groups(devices, retained)
    rows = []
    for index, device in enumerate(devices):
        if index in retained:
            state = "retained"
        elif device.transport != "ssh":
            state = tls_state
        elif pins is None:
            state = "no_known_hosts"
        else:
            try:
                _pins(paramiko, pins, pin_target(device.host, device.port))
            except TransportError as exc:
                state = exc.code
            else:
                state = "trust_entry_present"
        rows.append(
            {
                "device": device.name,
                "host": device.host,
                "port": device.port,
                "transport": device.transport,
                "account": device.account,
                "auth_method": device.auth_method,
                "conditional": not device.seed,
                "local_trust": state,
                "attention": state not in VALID,
            }
        )
    return {
        "scope": "Local inputs only. Remote identity, reachability, credentials and authorization are untested.",
        "accounts": [
            {"account": g.label, "auth_method": g.method, "targets": len(g.indices)}
            for g in bindings
        ],
        "listed": len(devices),
        "retained": len(retained),
        "attention": sum(r["attention"] for r in rows),
        "devices": rows,
    }
