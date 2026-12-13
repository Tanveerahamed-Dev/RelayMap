"""Render an offline review. No external resources or executable archive data."""

from .archive_reader import encoded
from .operation_sources import _asset, _hash


def render(model):
    data = (
        encoded(model)
        .decode("ascii")
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("&", r"\u0026")
    )
    css = _asset("archive.css")
    script = _asset("archive.js")
    policy = (
        "default-src 'none'; connect-src 'none'; base-uri 'none'; object-src 'none'; "
        "form-action 'none'; img-src 'none'; style-src "
        + _hash(css)
        + "; script-src "
        + _hash(script)
        + " "
        + _hash(data)
    )
    return (
        _asset("archive.html")
        .replace("{{POLICY}}", policy)
        .replace("{{CSS}}", css)
        .replace("{{SCRIPT}}", script)
        .replace("{{DATA}}", data)
    ).encode("utf-8")
