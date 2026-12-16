"""Opt-in family observations from a saved, classified version reply.

This report does not select a profile, plan commands, or change saved receipts.
"""

from itertools import islice
import re

from .catalog import parse
from .inventory import classify


_FAMILIES = {
    "arista_eos": ("arista", "eos"),
    "brocade_fastiron": ("brocade", "fastiron"),
    "cisco_asa": ("cisco", "asa"),
    "cisco_ios": ("cisco", "ios-family"),
    "cisco_nxos": ("cisco", "nx-os"),
    "cisco_s300": ("cisco", None),
    "cisco_xr": ("cisco", "ios-xr"),
    "juniper_junos": ("juniper", "junos"),
}

_LINE_FLAGS = re.IGNORECASE | re.MULTILINE | re.ASCII
_IOS_PRIMARY = re.compile(r"^[ \t]*Cisco IOS Software\b[^\n]*", _LINE_FLAGS)
_IOS_UPTIME = re.compile(r"^[ \t]*\S+[ \t]+uptime[ \t]+is[ \t]", _LINE_FLAGS)
_XE_HEADING = re.compile(
    r"^[ \t]*(?:"
    r"(?P<inline_xe_heading>Cisco IOS Software[ \t]*,[ \t]*IOS[- ]XE Software)|"
    r"(?P<dedicated_xe_heading>Cisco IOS[- ]XE Software)"
    r")\b[^\n]*",
    _LINE_FLAGS,
)
_RELEASE_FIELD = re.compile(r",[ \t]*Version[ \t]+([^, \t]+)", re.IGNORECASE | re.ASCII)
_DEDICATED_RELEASE = re.compile(
    r"[ \t]*Cisco IOS[- ]XE Software[ \t]*,[ \t]*Version[ \t]+([^, \t]+)[ \t]*",
    re.IGNORECASE | re.ASCII,
)
_INLINE_PREFIX = re.compile(
    r"[ \t]*Cisco IOS Software[ \t]*,[ \t]*IOS[- ]XE Software[ \t]*,",
    re.IGNORECASE | re.ASCII,
)
# Cisco publishes this notice in addition to the real version heading. It
# is neither positive evidence nor an additional version record.
_XE_COPYRIGHT_NOTICE = re.compile(
    r"[ \t]*Cisco IOS[- ]XE Software[ \t]*,[ \t]*Copyright[ \t]+\([cC]\)[ \t]+"
    r"[0-9]{4}(?:-[0-9]{4})?[ \t]+by[ \t]+Cisco Systems,?[ \t]+Inc\.?[ \t]*",
    re.IGNORECASE | re.ASCII,
)
_NON_LF_BREAKS = re.compile(r"[\x85\u2028\u2029]")
_DOTTED_RELEASE = re.compile(r"([0-9.]+)([a-z][a-z0-9]*)?", re.IGNORECASE | re.ASCII)
# A second independent software record can donate or overwrite the parsed version.
# Refuse a refinement rather than trusting the ambiguous field.
_SOFTWARE_RECORD = re.compile(
    r"^[^\n]*Software,*[^\S\n]+\(\S+\),[^\S\n]+Version[^\S\n]+\S",
    re.IGNORECASE | re.MULTILINE,
)


def _release_field(line):
    fields = _RELEASE_FIELD.findall(line)
    return fields[0] if len(fields) == 1 else None


def _release_key(value):
    """Compare supported dotted numbers and their suffix, not arbitrary trains."""
    match = _DOTTED_RELEASE.fullmatch(value or "")
    if match is None:
        return None
    number, suffix = match.groups()
    parts = number.split(".")
    if not 2 <= len(parts) <= 6 or any(not 1 <= len(part) <= 8 for part in parts):
        return None
    return tuple(int(part) for part in parts), (suffix or "").lower()


def _observation(state, vendor=None, family=None, reason=None, evidence=()):
    return {
        "state": state,
        "vendor": vendor,
        "family": family,
        "reason": reason,
        "evidence": list(evidence),
    }


def classify_with_family_evidence(body, candidates):
    """Return the legacy decision and an independent, display-only observation."""
    decision = classify(body, candidates)
    profile = decision["matched_profile"]
    if decision["error"] is not None or profile is None:
        return decision, _observation("withheld", reason=decision["error"])

    vendor, family = _FAMILIES.get(profile, (None, None))
    # Match the line numbering used by the existing version-boundary receipt.
    text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    primary_line = decision["sections"]["headings"][0]["line"]
    primary = {"kind": "profile_heading", "line": primary_line}
    hints = list(islice(
        (line for line in _XE_HEADING.finditer(text) if not _XE_COPYRIGHT_NOTICE.fullmatch(line[0])),
        2,
    ))

    def line_number(match):
        return text.count("\n", 0, match.start()) + 1

    witnesses = [primary, *(
        {"kind": match.lastgroup, "line": line_number(match)} for match in hints
    )]
    if profile != "cisco_ios":
        if hints:
            return decision, _observation(
                "withheld", vendor, reason="xe_heading_conflicts_with_profile", evidence=witnesses
            )
        return decision, _observation(
            "observed" if family else "profile_only", vendor, family,
            reason=None if family else "no_qualified_family_label", evidence=witnesses
        )
    if not hints:
        return decision, _observation(
            "family_only", vendor, family, "ios_variant_not_established", witnesses
        )
    if len(hints) > 1:
        return decision, _observation(
            "withheld", vendor, reason="multiple_xe_headings", evidence=witnesses
        )

    if _NON_LF_BREAKS.search(text):
        return decision, _observation(
            "withheld", vendor, reason="nonstandard_version_line_break", evidence=witnesses
        )

    hint = hints[0]
    title = _IOS_PRIMARY.search(text)
    if title is None or line_number(title) != primary_line:
        return decision, _observation(
            "withheld", vendor, reason="missing_primary_version_line", evidence=witnesses
        )
    uptime = _IOS_UPTIME.search(text)
    if uptime is None or uptime.start() <= title.start():
        return decision, _observation(
            "withheld", vendor, reason="unexpected_version_record_order", evidence=witnesses
        )

    primary_release = _release_field(title[0])
    records = list(islice(_SOFTWARE_RECORD.finditer(text), 2))
    if len(records) > 1:
        conflicting = [
            {"kind": "software_version_record", "line": line_number(record)}
            for record in records if record.start() != title.start()
        ]
        return decision, _observation(
            "withheld", vendor, reason="multiple_software_version_records",
            evidence=witnesses + conflicting,
        )
    if primary_release is None or not records or records[0].start() != title.start():
        return decision, _observation(
            "withheld", vendor, reason="missing_primary_version_value", evidence=witnesses
        )
    primary_key = _release_key(primary_release)
    if primary_key is None:
        return decision, _observation(
            "withheld", vendor, reason="unsupported_primary_release_format", evidence=witnesses
        )
    # Check the same pinned parser used by classification for a binding between
    # the selected primary line and its interpreted release, not just the banner.
    parsed_release = parse(profile, "version", body)[0].get("version")
    if parsed_release != primary_release:
        return decision, _observation(
            "withheld", vendor, reason="parsed_version_disagrees_with_primary", evidence=witnesses
        )

    if hint.lastgroup == "inline_xe_heading":
        if hint.start() != title.start() or not _INLINE_PREFIX.match(title[0]):
            return decision, _observation(
                "withheld", vendor, reason="xe_heading_outside_version_block", evidence=witnesses
            )
    else:
        if hint.end() > title.start() or text[hint.end():title.start()].strip():
            return decision, _observation(
                "withheld", vendor, reason="xe_heading_outside_version_block", evidence=witnesses
            )
        dedicated_release = _DEDICATED_RELEASE.fullmatch(hint[0])
        outer = _release_key(
            dedicated_release[1] if dedicated_release and _release_field(hint[0]) else None
        )
        if outer is None or outer != primary_key:
            return decision, _observation(
                "withheld", vendor,
                reason="xe_release_mismatch" if outer is not None
                else "xe_releases_not_comparable",
                evidence=witnesses,
            )
    return decision, _observation("observed", vendor, "ios-xe", evidence=witnesses)
