"""OAuth 2.1 browser login for FastMCP servers whose login is a form checked by the service behind them."""

from sesamcp.signin.email import EmailLogin
from sesamcp.signin.middleware import BearerPrefixMiddleware, OriginMiddleware
from sesamcp.signin.oidc import OidcLogin
from sesamcp.signin.pages import LoginField, PageTheme
from sesamcp.signin.provider import LoginClient, LoginOAuthProvider, LoginRejected
from sesamcp.signin.store import build_store

__all__ = [
    "BearerPrefixMiddleware",
    "EmailLogin",
    "LoginClient",
    "LoginField",
    "LoginOAuthProvider",
    "LoginRejected",
    "OidcLogin",
    "OriginMiddleware",
    "PageTheme",
    "build_store",
]
