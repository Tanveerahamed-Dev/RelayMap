"""Account for unbound replies without retaining unknown commands or reply text.

This is a triage screen. A nonempty frame is never a successful parse.
"""

import re

from .archive_reader import sha
from .catalog import _REJECTION, PAGER
from .inventory import PAGING

# Exact saved initialization probe. The matching task has its own role, even
# on an image where the base of the expression resembles a version request.
_PROBE = "620877bca7a63aff3bd949361d5c64f18a6cb620c7a73382ccd4aca3d5b7554c"
_IOS = ("cisco@ios", "cisco@ios-xe")
_CTRL = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
ROLES = (
    "reported_error",
    "delivery_unknown",
    "unconfirmed_frame",
    "session_setup",
    "capability_probe",
    "blank",
    "terminal_control",
    "diagnostic_marker",
    "nonempty",
)


def screen(family, profile, name, error, body):
    """One disposition per unbound attempt. Prioritize delivery and boundaries."""
    if error in ("reported_error", "delivery_unknown"):
        return error
    if error not in (None, "empty_output") or body is None:
        return "unconfirmed_frame"
    if name == PAGING.get(profile):
        return "session_setup"
    if family in _IOS and sha(name.encode("utf-8")) == _PROBE:
        return "capability_probe"
    if not body.strip(b" \t\r\n"):
        return "blank"
    if _CTRL.search(body) or PAGER.search(body):
        return "terminal_control"
    try:
        text = body.decode("utf-8")
    except UnicodeError:
        return "terminal_control"
    if _REJECTION.search(text):
        return "diagnostic_marker"
    return "nonempty"
