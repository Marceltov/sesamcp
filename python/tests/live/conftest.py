import os

import pytest


def pytest_collection_modifyitems(config, items):
    """Skip the live tests unless SESAMCP_LIVE=1: they need the running stack run-tests.sh starts."""
    if os.environ.get("SESAMCP_LIVE") == "1":
        return
    skip = pytest.mark.skip(reason="live test: run ./run-tests.sh (needs the dev stack)")
    for item in items:
        if "tests/live/" in str(item.fspath):
            item.add_marker(skip)
