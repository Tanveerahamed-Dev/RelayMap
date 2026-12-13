"""Explain a specific unavailable IOS route table in an offline archive."""

import ipaddress
import re

_GATEWAY = re.compile(rb"Default gateway is ([0-9.]{7,15})")
_HEADINGS = re.compile(rb"Host +Gateway +Last Use +Total Uses +Interface")


def diagnostic(profile, dataset, body):
    """Recognize the three documented lines after a failed route parse.

    This describes an observed display only. It returns neither an address
    nor a route, and does not change the direct collector's replay result.
    """
    if (profile, dataset) != ("cisco_ios", "routes"):
        return None
    if not isinstance(body, bytes) or len(body) > 4096:
        return None
    text = body.replace(b"\r\r\n", b"\n").replace(b"\r\n", b"\n")
    lines = [s.strip(b" ") for s in text.split(b"\n") if s.strip(b" ")]
    if len(lines) != 3 or not _HEADINGS.fullmatch(lines[1]):
        return None
    first = _GATEWAY.fullmatch(lines[0])
    if not first or lines[2] != b"ICMP redirect cache is empty":
        return None
    try:
        gateway = ipaddress.IPv4Address(first[1].decode("ascii"))
    except ValueError:
        return None
    if gateway.is_unspecified or gateway.is_multicast or int(gateway) == 0xFFFFFFFF:
        return None
    return "default_gateway_only"
