"""Verify two already-local files before replaying one modeled ACL decision."""

from pathlib import Path
import json

from .engine import digest
from .inventory import read_file
from .ipv4_acl_evidence import MAX_ACL_BYTES, explain_ipv4_acl
from .storage import local_output


_MAX_QUESTION_BYTES = 32 << 10


def _unique_pairs(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate ACL question key")
    return value


def _reject_constant(_):
    # Do not treat JSON NaN or Infinity as reviewed explicit null.
    raise ValueError("ACL question must use valid JSON numbers")


def _question(body):
    try:
        value = json.loads(body.decode("utf-8-sig"), object_pairs_hook=_unique_pairs,
                           parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("invalid ACL question JSON") from None
    if (type(value) is not dict or value.keys() != {"schema", "acl", "flow", "expected_sequences"}
            or type(value["schema"]) is not int or value["schema"] != 1):
        raise ValueError("use a version 1 ACL question with acl, flow and expected_sequences")
    return value


def explain_saved_acl(reply: Path, question: Path, *, expected=None, expected_question=None):
    """Use only the two named local files. No current-policy or source claim."""
    question_bytes = read_file(local_output(question), _MAX_QUESTION_BYTES)
    question_sha = digest(question_bytes)
    if expected_question is not None and question_sha != expected_question:
        raise ValueError("ACL question digest mismatch")
    query = _question(question_bytes)

    reply_bytes = read_file(local_output(reply), MAX_ACL_BYTES)
    result = explain_ipv4_acl(reply_bytes, query["flow"], acl=query["acl"], expected_sha256=expected,
                              expected_sequences=query["expected_sequences"])
    if result["reason"] == "body_digest_mismatch":
        raise ValueError("saved ACL reply digest mismatch")
    return {**result, "question_sha256": question_sha, "expected_question_checked": expected_question is not None}
