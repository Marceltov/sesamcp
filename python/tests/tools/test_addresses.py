"""An address that wraps another is as private as the one it wraps."""

import pytest
from sesamcp.tools.upload import Fetcher


@pytest.mark.parametrize(
    "address, open_, home",
    [
        ("8.8.8.8", True, True),
        ("2606:4700::1111", True, True),
        ("10.0.0.1", False, True),
        ("fd00::1", False, True),
        ("::ffff:10.0.0.1", False, True),
        ("192.88.99.1", False, False),
        ("127.0.0.1", False, False),
        ("::ffff:127.0.0.1", False, False),
        ("::7f00:1", False, False),
        ("64:ff9b::7f00:1", False, False),
        ("64:ff9b::a00:1", False, False),
        ("64:ff9b:1::a00:1", False, False),
        ("::ffff:0:a00:1", False, False),
        ("2002:7f00:1::", False, False),
        ("2001:0:a00:1::", False, False),
        ("169.254.169.254", False, False),
        ("fe80::1%eth0", False, False),
        ("100.64.0.1", False, False),
        ("0.0.0.0", False, False),
        ("224.0.0.1", False, False),
        ("255.255.255.255", False, False),
        ("192.0.2.1", False, False),
        ("3fff::1", False, False),
        ("fec0::1", False, False),
    ],
)
def test_addresses(address, open_, home):
    assert Fetcher({"h"}, 1)._allowed(address) is open_  # noqa: SLF001 - the address rule alone, without resolving names
    assert Fetcher({"h"}, 1, private=True)._allowed(address) is home  # noqa: SLF001 - the address rule alone, without resolving names
