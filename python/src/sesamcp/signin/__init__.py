"""OAuth 2.1 browser login for FastMCP servers whose login is a form checked by the service behind them."""

from sesamcp.signin.middleware import BearerPrefixMiddleware
from sesamcp.signin.oidc import OidcLogin
from sesamcp.signin.pages import LoginField, PageTheme
from sesamcp.signin.provider import LoginClient, LoginOAuthProvider, LoginRejected
from sesamcp.signin.store import build_store

__all__ = ["BearerPrefixMiddleware", "LoginClient", "LoginField", "LoginOAuthProvider", "LoginRejected", "OidcLogin", "PageTheme",
           "build_store"]
