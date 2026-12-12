"""RelayMap network snapshot collector."""

__version__ = "0.14.0"

# Explicit tested recording generations. Never accept unknown versions based
# only on a numeric comparison.
TREE_QUERIES = (__version__,)
SWITCHING = ("0.13.0", *TREE_QUERIES)
BRANCHED = ("0.12.0",*SWITCHING)
DASHBOARD_NETWORK = ("0.11.0", *BRANCHED)
TIMED = ("0.10.0", *DASHBOARD_NETWORK)
