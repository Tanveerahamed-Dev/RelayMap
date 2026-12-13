"""RelayMap network snapshot collector."""

__version__ = "0.30.0"

# Explicit tested recording generations. Never accept unknown versions based
# only on a numeric comparison.
APIC = (__version__,)
BATCH = ("0.29.0", *APIC)
CAMPUS_ACCESS = ("0.28.0", *BATCH)
ACTIVITY = ("0.27.0", *CAMPUS_ACCESS)
OPERATION_SOURCES = ("0.26.0", *ACTIVITY)
ROUTE_LIMITS = ("0.25.0", *OPERATION_SOURCES)
XR_TABLES = ("0.24.0", *ROUTE_LIMITS)
CATALYST = ("0.23.0", *XR_TABLES)
SSH_READS = ("0.22.0", *CATALYST)
SITE_JOBS = ("0.21.0", *SSH_READS)
ROUTEROS = ("0.20.0", *SITE_JOBS)
HISTORY_SEEDS = ("0.19.0", *ROUTEROS)
REFERENCE = ("0.18.0", *HISTORY_SEEDS)
MANAGER = ("0.17.0", *REFERENCE)
VEDGE = ("0.16.0", *MANAGER)
FILTERED = ("0.15.0", *VEDGE)
TREE_QUERIES = ("0.14.0", *FILTERED)
SWITCHING = ("0.13.0", *TREE_QUERIES)
BRANCHED = ("0.12.0",*SWITCHING)
DASHBOARD_NETWORK = ("0.11.0", *BRANCHED)
TIMED = ("0.10.0", *DASHBOARD_NETWORK)
