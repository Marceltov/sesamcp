"""The `sesamcp` command: serve the config file's service, `sesamcp hash`, `sesamcp check <file>`."""

import getpass
import logging
import os
import sys
from pathlib import Path

from sesamcp.config import FORM_KINDS, ConfigError, load_config, load_service_config
from sesamcp.login import hash_password


def hash_command() -> int:
    """`sesamcp hash`: read a password twice without echo and print its argon2id hash."""
    password = getpass.getpass("Password: ")
    if not password:
        print("sesamcp: the password is empty", file=sys.stderr)
        return 1
    if getpass.getpass("Again: ") != password:
        print("sesamcp: the passwords differ", file=sys.stderr)
        return 1
    print(hash_password(password))
    return 0


def check_command(path: str) -> int:
    """`sesamcp check <file>`: load a config the way the service does (with this environment)."""
    try:
        service = load_service_config(Path(path), os.environ)
    except ConfigError as e:
        print(f"sesamcp: {e}", file=sys.stderr)
        return 1
    mode = "openapi" if service.openapi else "proxy"
    ways = [k for k in (*FORM_KINDS, "oidc", "app", "email") if getattr(service.login, k) is not None]
    print(f"{path}: ok ({mode} mode, {service.service_name}, sign-in: {' + '.join(ways)})")
    return 0


def main() -> None:
    """Run what the arguments ask: `hash`, `check <file>`, or with none the service itself; a config it can't use ends it with exit code 1."""
    if sys.argv[1:] == ["hash"]:
        sys.exit(hash_command())
    if sys.argv[1:2] == ["check"]:
        if len(sys.argv) != 3:
            print("usage: sesamcp check <config.yaml>", file=sys.stderr)
            sys.exit(2)
        sys.exit(check_command(sys.argv[2]))
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        config = load_config(os.environ)
    except ConfigError as e:
        print(f"sesamcp: {e}", file=sys.stderr)
        sys.exit(1)
    import uvicorn

    from sesamcp.app import build_service_app

    app = build_service_app(config, Path(os.environ.get("SESAMCP_DATA", "").strip() or "/data/oauth"), env=dict(os.environ))
    uvicorn.run(
        app, host=os.environ.get("MCP_HOST", "0.0.0.0"), port=config.port, log_level="warning", proxy_headers=False
    )  # the sign-in reads X-Forwarded-For itself (signin/limit.py)
