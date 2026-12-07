"""Where a code may be sent."""

import pytest

from tests.signin.conftest import REDIRECT


@pytest.mark.parametrize(
    ("uri", "status"),
    [
        ("https://claude.ai/api/mcp/auth_callback", 201),
        (REDIRECT, 201),
        ("http://127.0.0.1:33418/cb", 201),
        ("http://[::1]:1/cb", 201),
        ("cursor://anysphere.cursor-retrieval/oauth/cb", 201),
        ("http://client.example/cb", 400),
        ("http://localhost.evil.example/cb", 400),
        ("javascript:alert(1)", 400),
        ("data:text/html,x", 400),
        ("file:///etc/passwd", 400),
    ],
)
def test_only_a_safe_redirect_is_registered(client, uri, status):
    r = client.post(
        "/register",
        json={
            "client_name": "x",
            "redirect_uris": [uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        },
    )
    assert r.status_code == status and (status == 201 or r.json()["error"] == "invalid_redirect_uri")
