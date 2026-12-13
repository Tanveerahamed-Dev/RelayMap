"""Narrow ASA route layouts with no interface column. See docs/discovery.md."""

import ipaddress
import re
from collections import Counter

PROFILE = "cisco_asa"

# The ordinary NTC row has a separate uptime, followed by an optional port.
# A clock by itself is not an interface. Match only Cisco's single-line BGP
# layout, with every non-optional value present on that very line.
_BGP = re.compile(
    r"B +([0-9.]+) +([0-9.]+) +\[([0-9]+)/([0-9]+)\] +via +([0-9.]+), "
    r"([0-9]{2}:[0-5][0-9]:[0-5][0-9]) *"
)


def check_interfaces(text, rows):
    empty = [row for row in rows if not row["nexthopif"]]
    if not empty:
        return
    observed = Counter(
        match.groups() for line in text.split("\n") if (match := _BGP.fullmatch(line))
    )
    claimed = Counter()
    for row in empty:
        if row["protocol"] != "B" or row["type"]:
            raise ValueError("incomplete_output")
        try:
            ipaddress.IPv4Address(row["nexthopip"])
        except ValueError:
            raise ValueError("invalid_value") from None
        claimed[
            tuple(
                row[k]
                for k in (
                    "network",
                    "netmask",
                    "distance",
                    "metric",
                    "nexthopip",
                    "uptime",
                )
            )
        ] += 1
    if observed != claimed:
        raise ValueError("incomplete_output")
