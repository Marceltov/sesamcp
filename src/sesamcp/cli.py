"""The `sesamcp` command: serve the config file's service, `sesamcp hash`, `sesamcp check <file>`."""

import getpass
import logging
import os
import sys

from sesamcp.config import ConfigError, load_config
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


def main() -> None:
    if sys.argv[1:] == ["hash"]:
        sys.exit(hash_command())
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        config = load_config(os.environ)
    except ConfigError as e:
        print(f"sesamcp: {e}", file=sys.stderr)
        sys.exit(1)
    import uvicorn

    from sesamcp.app import build_proxy_app
    uvicorn.run(build_proxy_app(config), host="0.0.0.0", port=config.port, log_level="warning")
