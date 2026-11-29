import json
from pathlib import Path

from sesamcp.tools.select import flatten_union, resolve_toolsets, select_operations, toolset_of

SPEC = json.loads((Path(__file__).parent.parent / "specs" / "petstore.json").read_text())


def ops(spec):
    return {op["operationId"] for item in spec["paths"].values() for op in item.values()
            if isinstance(op, dict) and "operationId" in op}


def test_toolset_of():
    assert toolset_of("/pets/{petId}") == "pets"
    assert toolset_of("/api/documents/{id}/", prefix="/api/") == "documents"


def test_toolsets_default_all_and_extra():
    assert resolve_toolsets(("pets",), "") == {"pets"}
    assert resolve_toolsets(("pets",), "all") is None
    assert resolve_toolsets(("pets",), "default, owners") == {"pets", "owners"}
    assert resolve_toolsets(("pets",), "Owners") == {"owners"}
    assert resolve_toolsets((), "") is None  # no default list: every operation


def test_select_by_toolset_never_exposed_and_replaced():
    kept = ops(select_operations(SPEC, toolsets={"pets", "admin", "files"}, never_exposed=("/admin",),
                                 replaced=("/files/{id}",)))
    assert kept == {"listPets", "createPet", "getPet", "updatePet", "deletePet"}


def test_put_dropped_when_patch_exists():
    kept = ops(select_operations(SPEC, toolsets=None))
    assert "replacePet" not in kept and "adoptPet" in kept


def test_flatten_union_offers_every_variant():
    body = SPEC["paths"]["/pets"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    flat = flatten_union(body)
    assert set(flat["properties"]) == {"name", "kind", "indoor", "breed"}
    assert flat["properties"]["kind"]["enum"] == ["cat", "dog"]
    assert flat["required"] == ["kind", "name"]
    assert "`cat` needs `indoor`" in flat["properties"]["kind"]["description"]


def test_select_normalizes_union_bodies():
    spec = select_operations(SPEC, toolsets=None)
    schema = spec["paths"]["/pets"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert "allOf" not in schema and "breed" in schema["properties"]


def test_custom_normalize_runs_after():
    seen = []
    select_operations(SPEC, toolsets={"pets"}, normalize=lambda method, op: seen.append(op["operationId"]) or op)
    assert "createPet" in seen


def test_json_is_preferred_over_other_bodies():
    body = {"content": {"multipart/form-data": {"schema": {}}, "application/json": {"schema": {"type": "object"}}}}
    spec = {"paths": {"/a": {"post": {"operationId": "a", "requestBody": body}}}}
    from sesamcp.tools.select import select_operations
    out = select_operations(spec, toolsets=None)
    assert list(out["paths"]["/a"]["post"]["requestBody"]["content"]) == ["application/json"]
    assert len(body["content"]) == 2
