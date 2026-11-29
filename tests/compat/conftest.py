import os
import shutil

import pytest


def pytest_collection_modifyitems(config, items):
    if os.environ.get("SESAMCP_COMPAT") == "1" and shutil.which("docker"):
        return
    skip = pytest.mark.skip(reason="compat test: SESAMCP_COMPAT=1 and docker (pulls the old mcp-login-proxy images)")
    for item in items:
        if "tests/compat/" in str(item.fspath):
            item.add_marker(skip)
