"""The example configs from docs/examples, loaded the way a deployment loads them."""

from pathlib import Path

from argon2 import PasswordHasher
from sesamcp.config import ServiceConfig, load_service_config

EXAMPLES = Path(__file__).parents[2] / "docs" / "examples"

PASSWORDS = {"marcel": "marcel-pw", "fabi": "fabi-pw"}
_HASHER = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)  # fast for tests, still argon2id
USERS = " ".join(f"{name}:{_HASHER.hash(pw)}" for name, pw in PASSWORDS.items())


def example(name: str, **env: str) -> ServiceConfig:
    """One of the example configs in examples/, its placeholders filled from `env`."""
    return load_service_config(EXAMPLES / f"{name}.yaml", env)


def trilium(url: str) -> ServiceConfig:
    """The Trilium example, in front of the fake at `url`."""
    return example("trilium", TRILIUM_URL=url)


def openbb(url: str) -> ServiceConfig:
    """The OpenBB example, in front of an MCP server at `url`, with the test's users."""
    return example("openbb", OPENBB_MCP_URL=f"{url}/mcp", OPENBB_MCP_USERS=USERS)


def opencloud(url: str) -> ServiceConfig:
    """The OpenCloud example, in front of an MCP server at `url`."""
    return example("opencloud", OPENCLOUD_MCP_URL=f"{url}/mcp")
