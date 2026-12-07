"""The login pages of both languages are the same design: the stylesheet, the variables a theme may set, the icons."""

import json
import subprocess

from conftest import ROOT

PYTHON = """import json
from sesamcp.signin import icons, pages
print(json.dumps([pages._STYLE, sorted(pages.THEME_VARIABLES), {n: icons.icon(n) for n in icons._NODES}]))"""
TYPESCRIPT = """const s = await import(process.argv[1] + "/dist/service/style.js");
console.log(JSON.stringify([s.STYLE, [...s.THEME_VARIABLES].sort(), Object.fromEntries(s.ICONS.map((n) => [n, s.icon(n)]))]))"""


def run(*command, cwd=None) -> list:
    """Run a command and read its output as JSON."""
    return json.loads(subprocess.run(command, check=True, capture_output=True, text=True, timeout=120, cwd=cwd).stdout)


PYTHON_RUN = ("uv", "run", "--project", str(ROOT / "python"), "--python", "3.12", "python", "-c", PYTHON)


def test_go_shows_the_same_pages_as_python(request):
    if request.config.getoption("--target") != "go":
        return  # that run has Go installed
    go = run("go", "run", "./internal/pages/style", cwd=ROOT / "go")
    assert go == run(*PYTHON_RUN)


def test_both_languages_show_the_same_pages(request):
    if request.config.getoption("--target") != "typescript":
        return  # only that run has both installed
    ts = run("node", "--input-type=module", "-e", TYPESCRIPT, str(ROOT / "typescript"))
    assert ts == run(*PYTHON_RUN)
