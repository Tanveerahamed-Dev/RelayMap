"""Navigation contract for the direct-device lab and its optional views."""

BASE = frozenset(
    [
        "inventory",
        "rounds",
        "connections",
        "gaps",
        "topology",
        "neighbors",
        "interfaces",
        "addresses",
        "components",
        "peers",
        "tables",
        "path",
        "endpoint",
        "review",
        "checks",
        "changes",
        "search",
    ]
)


def check_device_views(page, *extras):
    expected = BASE.union(extras)
    buttons = page.locator("#views button")
    actual = [item.get_attribute("data-view") for item in buttons.all()]
    assert len(actual) == len(set(actual)), actual
    assert set(actual) == expected, (expected - set(actual), set(actual) - expected)
    assert all(
        item.is_visible() for item in buttons.all() if page.viewport_size["width"] > 900
    )
    assert buttons.filter(has_text="Discovery rounds").count() == 1
