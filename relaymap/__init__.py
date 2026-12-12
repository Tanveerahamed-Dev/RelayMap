"""RelayMap network snapshot collector."""

__version__ = "0.12.0"

# Explicit tested recording generations. Never accept unknown versions based
# only on a numeric comparison.
BRANCHED = (__version__,)
DASHBOARD_NETWORK = ("0.11.0", *BRANCHED)
TIMED = ("0.10.0", *DASHBOARD_NETWORK)
