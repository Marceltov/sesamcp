import json
from pathlib import Path

import httpx2
import pytest

from sesamcp.tools.spec import SpecError, SpecSource, parse_spec, resolve_spec

PETSTORE = Path(__file__).parent.parent / "specs" / "petstore.json"
TEXT = PETSTORE.read_text()


def transport(routes):
    def handler(request):
        answer = routes.get(str(request.url))
        if answer is None:
            return httpx2.Response(404)
        return answer if isinstance(answer, httpx2.Response) else httpx2.Response(200, text=answer)
    return httpx2.MockTransport(handler)


def test_parse_json_and_yaml():
    assert parse_spec(TEXT, "x")["info"]["version"] == "1.2.3"
    assert parse_spec("openapi: 3.0.0\npaths: {}\n", "y")["paths"] == {}
    with pytest.raises(SpecError, match="empty"):
        parse_spec("  ", "z")
    with pytest.raises(SpecError, match="not a valid OpenAPI"):
        parse_spec("[1, 2]", "z")


def test_url_source():
    spec, origin = resolve_spec(SpecSource(url="http://app/openapi.json"),
                                transport=transport({"http://app/openapi.json": TEXT}))
    assert spec["paths"] and origin == "http://app/openapi.json"


def test_file_source():
    spec, origin = resolve_spec(SpecSource(file=PETSTORE))
    assert "/pets" in spec["paths"] and origin == str(PETSTORE)


def test_version_template_source():
    routes = {"http://app/api/version": json.dumps({"v": "1.2.3"}),
              "https://releases.example/v1.2.3/openapi.json": TEXT}
    spec, origin = resolve_spec(SpecSource(version_url="http://app/api/version", version_field="v",
                                           template="https://releases.example/v{version}/openapi.json"),
                                transport=transport(routes))
    assert origin == "https://releases.example/v1.2.3/openapi.json"


def test_version_failure_falls_back_to_bundled(capsys):
    spec, origin = resolve_spec(SpecSource(version_url="http://app/api/version", template="http://x/{version}",
                                           bundled=PETSTORE, wait=0), transport=transport({}))
    assert "bundled" in origin and "Falling back" in capsys.readouterr().err


def test_a_url_without_a_bundled_spec_fails():
    with pytest.raises(SpecError, match="404"):
        resolve_spec(SpecSource(url="http://app/missing", wait=0), transport=transport({}))


def test_a_url_falls_back_to_the_bundled_spec(capsys):
    spec, origin = resolve_spec(SpecSource(url="http://app/missing", bundled=PETSTORE, wait=0), transport=transport({}))
    assert "bundled" in origin and spec["paths"] and "Falling back" in capsys.readouterr().err


def test_5xx_is_retried_until_wait():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx2.Response(503) if len(calls) < 2 else httpx2.Response(200, text=TEXT)
    spec, _ = resolve_spec(SpecSource(url="http://app/s", wait=10), transport=httpx2.MockTransport(handler),
                           sleep=lambda s: None)
    assert len(calls) == 2 and spec["paths"]


@pytest.mark.parametrize("status", [200, 403])
def test_the_version_can_be_a_header_even_of_a_refusal(status):
    routes = {"http://app/ping": httpx2.Response(status, headers={"X-App-Version": "v1.2.3"}),
              "https://releases.example/v1.2.3/o.json": TEXT}
    _, origin = resolve_spec(SpecSource(version_url="http://app/ping", version_header="X-App-Version",
                                        template="https://releases.example/v{version}/o.json"), transport=transport(routes))
    assert origin == "https://releases.example/v1.2.3/o.json"


def test_an_answer_without_the_version_header_says_so():
    with pytest.raises(SpecError, match="X-App-Version"):
        resolve_spec(SpecSource(version_url="http://app/ping", version_header="X-App-Version", template="http://x/{version}"),
                     transport=transport({"http://app/ping": httpx2.Response(403)}))


def test_a_yaml_specs_numeric_keys_are_strings():
    spec = parse_spec("openapi: 3.0.0\npaths: {/a: {get: {responses: {200: {description: ok}}}}}\n", "y")
    assert list(spec["paths"]["/a"]["get"]["responses"]) == ["200"]
