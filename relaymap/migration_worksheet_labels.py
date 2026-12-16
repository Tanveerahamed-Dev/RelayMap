"""Conservative display labels for sharing a bounded local worksheet.

The verified JSON keeps the operator's exact declarations. These helpers
reduce common accidental copies of network addresses into exports; they
are not general anonymization of authored labels.
"""

import re


_IPV4_LIKE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", re.ASCII)
_OTHER_ADDRESS_LIKE = re.compile(r"(?i)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}"
                                 r"|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}"
                                 r"|(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}"
                                 r"|(?<![0-9a-z])[0-9a-f]{12}(?![0-9a-z])", re.ASCII)
_PORT = re.compile(r"[A-Za-z][A-Za-z-]{0,35}[0-9]{1,6}(?:/[0-9]{1,6}){0,6}", re.ASCII)


def display_migration_label(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("invalid worksheet display label")
    if _IPV4_LIKE.search(value) or _OTHER_ADDRESS_LIKE.search(value):
        return "Address-like label withheld"
    return value


def display_migration_port(value):
    if isinstance(value, str) and "/" in value and not _PORT.fullmatch(value):
        return "Non-port-shaped label withheld"
    return display_migration_label(value)
