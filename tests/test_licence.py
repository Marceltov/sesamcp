import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_agpl_everywhere_it_says_so():
    assert tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["license"] == "AGPL-3.0-only"
    assert "GNU AFFERO GENERAL PUBLIC LICENSE" in (ROOT / "LICENSE").read_text()[:200]
