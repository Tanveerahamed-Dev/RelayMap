"""Narrow saved response outcomes with no command generation or guessed rows.

See docs/archive-outcomes.md. A blank reply and an explicit printed total
are separate states. A disabled exporter is not an empty collector table.
"""

import re

from . import access_tables, recorded_version
from .archive_reader import sha

_ZERO = (
    b"MacAddress          IpAddress        Lease(sec)  Type           VLAN  Interface",
    b"------------------  ---------------  ----------  -------------  ----  --------------------",
    b"Total number of bindings: 0",
)

# Only the two fully recognized disabled main-cache layouts are covered.
# The short form does not prove the unprinted counters were zero.
_FLOW = "5f513440808359b839bb58f50ec953f8bc79454c249e4de8142664e5b6b66cd0"
_DISABLED = frozenset(
    {
        "f9100aecd0b3776830aeb977b6a9abb1f488f175e9855fd81281e4e57e083d90",
        "910fb1ef3779c4a27d133734e715700cd6c46e6061c6cf69a69ff130e491fbe8",
    }
)


def zero_bindings(body):
    """Require the whole three-line grid, in order and with supported endings."""
    if not isinstance(body, bytes) or len(body) > 4096:
        return False
    lines = re.sub(rb"\r{1,2}\n", b"\n", body).strip(b"\n").split(b"\n")
    if len(lines) != 3:
        return False
    # Both the unindented display and a uniformly indented public example
    # preserve all six column boundaries. No row content is skipped.
    return any(
        all(
            raw.rstrip(b" ") == indent + expected
            for raw, expected in zip(lines, _ZERO, strict=True)
        )
        for indent in (b"", b"  ")
    )


def recover(profile, event, reason):
    """Return None for a hold. An empty list requires positive zero evidence."""
    if profile != access_tables.IOS or event.match not in ("exact", "recorded"):
        return None
    if event.dataset == "version" and event.match == "exact":
        return recorded_version.recover(profile, event.body, reason)
    if (
        event.dataset == access_tables.BINDINGS
        and reason == "unrecognized_output"
        and zero_bindings(event.body)
    ):
        return []
    return None


def disabled_export(family, name, text):
    # Screen only after delivery, response boundaries and controls were checked.
    if (
        family not in ("cisco@ios", "cisco@ios-xe")
        or not 0 < len(name) <= 1024
        or not name.isascii()
        or sha(name.encode("ascii")) != _FLOW
        or len(text) > 2048
        or not text.isascii()
        or re.search(r"[^\x20-\x7e\t\n]", text)
    ):
        return False
    lines = [" ".join(line.split()) for line in text.split("\n") if line.strip()]
    return len(lines) in (5, 9) and sha("\n".join(lines).encode("ascii")) in _DISABLED
