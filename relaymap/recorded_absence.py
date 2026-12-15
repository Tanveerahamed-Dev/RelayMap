"""Two IOS-family saved observations with explicit statements of absence.

The archive caller must establish device attribution and a structured frame.
Each proof covers only the selected operation. No row or numerical count was
printed. See docs/recorded-absence.md for the scope and source checks.
"""

from .archive_reader import ensure, sha

TEMPLATES = "bgp_peer_policy_templates"
SPAN = "span_sessions"
COLUMNS = ()

# Complete request and body bytes, including the recorded ending and all
# line breaks. Never strip whitespace, accept a prefix or share a response
# between roles. These digests are selectors, not signatures.
_REQUESTS = {
    TEMPLATES: "bfee29805ebf4fa2f85e0088101510d5e4907e3e61d77b3062d67b0be4491f4c",
    SPAN: "e28a301de6ebe06c5b4a8deb34ecb2b2fdf0fa59f3302e441bc7b7113cdd612d",
}
_REPLIES = {
    TEMPLATES: "72a513cc5bf4e71a9a577eada694d4ba3338103a4463800cfe85bbb569756a3e",
    SPAN: "03f01cf3ef6ed957d44e72c98005b0085ea353e2441cc338cd266cfb0c10db3a",
}


def identify(family, name):
    if (
        type(family) is not str
        or family not in ("cisco@ios", "cisco@ios-xe")
        or type(name) is not str
        or not 0 < len(name) <= 128
        or not name.isascii()
    ):
        return None
    key = sha(name.encode("ascii"))
    matches = [dataset for dataset, digest in _REQUESTS.items() if digest == key]
    return matches[0] if len(matches) == 1 else None


def empty_summary(dataset, body):
    ensure(type(dataset) is str and dataset in _REPLIES, "unsupported_dataset")
    ensure(
        type(body) is bytes and 0 < len(body) <= 128 and sha(body) == _REPLIES[dataset],
        "absence_unconfirmed",
    )
    return {"state": "explicit_absence"}


def parse(dataset, body):
    empty_summary(dataset, body)
    return []


def annotations(dataset, body, rows):
    ensure(
        type(rows) is list and rows == parse(dataset, body),
        "recorded_projection_mismatch",
    )
    return []
