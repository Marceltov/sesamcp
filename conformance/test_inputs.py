"""The tools the languages generate from one awkward spec, compared with Python's: names, descriptions, hints and inputs. The
TypeScript run compares TypeScript with Python, the Go run Go with Python; Go's tools are Python's as they are, title and key order
included (as JSON values: the key order of a schema is not compared)."""

import copy
import json

import backend as fake
import pytest
from service import running
from test_service import config
from wire import body_of

REF = "#/components/schemas/"


def ref(name):
    """A reference to a schema of the spec's components."""
    return {"$ref": REF + name}


def op(body=None, required=True, kind="application/json", **more):
    """An operation with this JSON body (or another kind of body), and nothing else of note."""
    return {**({"requestBody": {"required": required, "content": {kind: {"schema": body}}}} if body else {}), "responses": {}, **more}


TEXT = {"type": "string"}
SCHEMAS = {
    "Node": {"type": "object", "properties": {"name": TEXT, "children": {"type": "array", "items": ref("Node")}}},
    "Owner": {"type": "object", "required": ["id", "name"], "properties": {"id": {"type": "integer", "readOnly": True}, "name": TEXT}},
    "Base": {
        "type": "object",
        "required": ["kind"],
        "properties": {"kind": TEXT, "owner": ref("Owner")},
        "discriminator": {"propertyName": "kind", "mapping": {"cat": REF + "Cat", "dog": "Dog", "far": "https://x/y"}},
    },
    "Cat": {"allOf": [ref("Base"), {"type": "object", "properties": {"indoor": {"type": "boolean"}, "size": {"type": "integer"}}}]},
    "Dog": {"allOf": [ref("Base"), {"type": "object", "required": ["breed"], "properties": {"breed": TEXT, "size": TEXT}}]},
    "Either": {"oneOf": [ref("Owner"), ref("Cat")]},
    "Alias": ref("Owner"),
    "Secret": {"type": "string", "readOnly": True},
    "a/b~c": {"type": "object", "properties": {"x": {"type": "integer"}}},
}
PATHS = {
    "/recursive": {"post": op(ref("Node"), operationId="recursive")},
    "/envelope": {
        "post": op(
            {
                "type": "object",
                "required": ["pet", "gone"],
                "properties": {
                    "pet": ref("Base"),
                    "owner": {**ref("Owner"), "description": "Who."},
                    "gone": ref("Secret"),
                    "alias": ref("Alias"),
                    "either": ref("Either"),
                    "slash": ref("a~1b~0c"),
                    "part": ref("Owner/properties/name"),
                },
            },
            operationId="envelope",
        )
    },
    "/variants": {"post": op(ref("Base"), operationId="variants"), "patch": op(ref("Cat"), required=False, operationId="cat")},
    "/all": {
        "post": op(
            {
                "allOf": [ref("Owner"), {"type": "object", "required": ["extra"], "properties": {"extra": TEXT, "name": {"type": "integer"}}}],
                "description": "All.",
            },
            operationId="all",
        )
    },
    "/nullable": {
        "post": op(
            {
                "type": "object",
                "properties": {
                    "a": {"type": "string", "nullable": True, "enum": ["x"]},
                    "b": {"nullable": True, "oneOf": [TEXT, {"type": "integer"}]},
                    "c": {"nullable": True, "allOf": [ref("Owner")]},
                    "d": {"type": "integer", "minimum": 1, "exclusiveMinimum": True, "maximum": 9, "exclusiveMaximum": False},
                    "e": {
                        "type": "array",
                        "items": {"type": "object", "properties": {"r": {"type": "string", "readOnly": True}, "w": {"type": "string", "writeOnly": True}}},
                    },
                    "f": {"type": "object", "additionalProperties": {"type": "string", "nullable": True}},
                    "g": {"type": "string", "deprecated": True, "default": "q"},
                },
            },
            operationId="nullable",
        )
    },
    "/union": {
        "post": op(
            {
                "discriminator": {"propertyName": "t"},
                "oneOf": [{"type": "object", "properties": {"t": {"type": "string", "enum": ["a"]}, "x": TEXT}}, {"type": "object", "properties": {"t": TEXT}}],
            },
            operationId="union",
        )
    },
    "/list": {"post": op({"type": "array", "items": ref("Owner"), "title": "Owners List"}, operationId="list")},
    "/number": {"post": op({"type": "integer", "title": "1st"}, kind="text/plain", operationId="number")},
    "/form": {
        "post": op(
            {"type": "object", "properties": {"a": {"type": "array", "items": TEXT}, "o": ref("Owner")}},
            kind="application/x-www-form-urlencoded",
            operationId="form",
        )
    },
    "/same/{id}/{other}": {
        "parameters": [
            {"name": "id", "in": "path", "required": True, "schema": TEXT, "description": "The id."},
            {"name": "other", "in": "path", "required": True, "schema": ref("Alias"), "example": "o1"},
            {"name": "page", "in": "query", "schema": {"type": "integer", "default": 1}},
        ],
        "put": op(
            {"type": "object", "properties": {"id": TEXT, "page": TEXT}},
            operationId="same",
            parameters=[
                {"name": "other", "in": "query", "schema": {"type": "array", "items": ref("Owner")}},
                {"name": "page", "in": "query", "description": "Which page.", "schema": {"type": "integer", "default": 2}},
                {"name": "filter", "in": "query", "content": {"application/json": {"schema": {"type": "object", "properties": {"a": TEXT}}}}},
            ],
        ),
    },
    "/names": {"get": op(operationId="get-pet.by id__extra", summary="One"), "post": op(operationId="getpet"), "delete": op(operationId="x" * 70)},
    "/names2": {"get": op(operationId="get_pet_by_id", description="Two"), "post": op(operationId="get_pet_by_id__b", summary="")},
    "/cursor": {"get": op(operationId="cursor", parameters=[{"name": "cursor", "in": "query", "schema": TEXT}])},
    "/photo": {
        "post": op(
            {"type": "object", "properties": {"title": TEXT, "photo": {"type": "string", "format": "binary"}}}, kind="multipart/form-data", operationId="photo"
        )
    },
    "/gone": {"delete": op(operationId="gone", summary="Cannot be undone, says the app.")},
}


def generated(target, spec, tmp_path) -> list[dict]:
    """The tools a service generates from this spec, as tools/list gives them."""
    backend = fake.Backend()
    try:
        (tmp_path / "spec.json").write_text(json.dumps(spec))
        c = config(backend.url)
        c["openapi"] = {"spec": {"file": "spec.json"}, "api_url": f"{backend.url}/api", "never_exposed": ["/nothing"]}
        with running(target, c, backend, tmp_path) as s:
            return body_of(s.rpc("tools/list", token="key-ada"))["result"]["tools"]
    finally:
        backend.close()


def told(tool: dict) -> dict:
    """What a client reads. The title is FastMCP's own rendering of the name; an empty `required` says the same as none."""

    def same(node):
        if isinstance(node, dict):
            return {k: sorted(v) if k == "required" and isinstance(v, list) else same(v) for k, v in node.items() if (k, v) != ("required", [])}
        return [same(v) for v in node] if isinstance(node, list) else node

    return same({k: tool.get(k) for k in ("name", "description", "annotations", "inputSchema")})


def exactly(tool: dict) -> dict:
    """Everything a client reads but FastMCP's own `_meta` (its tags)."""
    return {k: v for k, v in tool.items() if k != "_meta"}


@pytest.mark.parametrize("version", ["3.0.3", "3.1.0"])
def test_the_languages_generate_the_same_tools(request, version, tmp_path):
    other = request.config.getoption("--target")
    if other == "python":
        return  # the other runs compare with it
    paths = copy.deepcopy(PATHS)
    if version == "3.1.0":
        del paths["/nullable"]  # 3.0's keywords
    spec = {"openapi": version, "info": {"title": "t", "version": "1"}, "paths": paths, "components": {"schemas": SCHEMAS}}
    lists = {}
    for target in ("python", other):
        (tmp_path / target).mkdir()
        lists[target] = {t["name"]: (exactly if other == "go" else told)(t) for t in generated(target, spec, tmp_path / target)}
    assert list(lists["python"]) == list(lists[other]) and len(lists["python"]) > 15
    for name, tool in lists["python"].items():
        assert lists[other][name] == tool, name
