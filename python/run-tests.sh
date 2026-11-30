#!/usr/bin/env bash
#
# The live tests against the dev stack: build & start -> pytest tests/live -> stop (EXIT trap, so it
# also runs when a test fails). Extra arguments go to pytest.
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

trap 'docker compose down --volumes' EXIT
docker compose up -d --build --wait --wait-timeout 300
SESAMCP_LIVE=1 uv run pytest tests/live "$@"
