"""OpenAPI Overlay 1.0: patches to a spec, applied in order, without touching the input."""

import copy

import pytest

from sesamcp.tools.overlay import OverlayError, apply_overlay

SPEC = {"openapi": "3.0.0", "info": {"title": "t", "version": "2"}, "paths": {
    "/pets/{id}": {"post": {"operationId": "updatePet", "parameters": [{"name": "fields", "in": "query"},
                                                                         {"name": "id", "in": "query"}]}}},
    "components": {"schemas": {"Pet": {"type": "object", "required": ["name"], "properties": {"name": {}}},
                               "Dog": {"type": "object", "required": ["x"]}, "Bare": {"type": "object"}}}}


def overlay(*actions):
    return {"overlay": "1.0.0", "info": {"title": "o", "version": "1"}, "actions": list(actions)}


def test_update_merges_objects_and_leaves_the_input_alone():
    before = copy.deepcopy(SPEC)
    out = apply_overlay(SPEC, overlay({"target": "$.components.schemas.Pet.properties",
                                       "update": {"design_id": {"type": "string"}}}))
    assert out["components"]["schemas"]["Pet"]["properties"] == {"name": {}, "design_id": {"type": "string"}}
    assert SPEC == before


def test_update_appends_to_a_list():
    out = apply_overlay(SPEC, overlay({"target": "$.paths['/pets/{id}'].post.parameters", "update": {"name": "q"}}))
    assert [p["name"] for p in out["paths"]["/pets/{id}"]["post"]["parameters"]] == ["fields", "id", "q"]


def test_a_filter_finds_a_parameter_by_name():
    target = "$.paths['/pets/{id}'].post.parameters[?(@.name=='fields')]"
    out = apply_overlay(SPEC, overlay({"target": target, "update": {"explode": False}}))
    assert out["paths"]["/pets/{id}"]["post"]["parameters"] == [{"name": "fields", "in": "query", "explode": False},
                                                                {"name": "id", "in": "query"}]


def test_remove_with_wildcard_and_from_a_list():
    out = apply_overlay(SPEC, overlay({"target": "$.components.schemas.*.required", "remove": True},
                                      {"target": "$.paths['/pets/{id}'].post.parameters[?(@.name=='id')]",
                                       "remove": True}))
    assert not any("required" in s for s in out["components"]["schemas"].values())
    assert [p["name"] for p in out["paths"]["/pets/{id}"]["post"]["parameters"]] == ["fields"]


def test_remove_every_item_of_a_list():
    out = apply_overlay(SPEC, overlay({"target": "$.paths['/pets/{id}'].post.parameters[*]", "remove": True}))
    assert out["paths"]["/pets/{id}"]["post"]["parameters"] == []


def test_actions_run_in_order():
    out = apply_overlay(SPEC, overlay({"target": "$.info", "update": {"x": {"a": 1}}},
                                      {"target": "$.info.x", "update": {"b": 2}}, {"target": "$.info.x.a", "remove": True}))
    assert out["info"]["x"] == {"b": 2}


def test_one_update_for_many_targets_is_not_shared():
    out = apply_overlay(SPEC, overlay({"target": "$.components.schemas.*", "update": {"properties": {"z": {}}}}))
    schemas = out["components"]["schemas"]
    schemas["Dog"]["properties"]["only"] = {}
    assert "only" not in schemas["Bare"]["properties"]


def test_a_target_that_matches_nothing_is_logged_not_fatal(caplog):
    assert apply_overlay(SPEC, overlay({"target": "$.paths['/gone']", "update": {"x": 1}})) == SPEC
    assert "/gone" in caplog.text


@pytest.mark.parametrize("bad", [{"target": "$[", "remove": True}, {"target": "$.info", "update": "text"},
                                 {"target": "$.info"}, {"update": {}}])
def test_an_action_that_cannot_work_is_an_error_naming_it(bad):
    with pytest.raises(OverlayError, match="action 1"):
        apply_overlay(SPEC, overlay(bad))


@pytest.mark.parametrize("bad", [{}, [], {"overlay": "2.0.0", "actions": []}])
def test_not_an_overlay(bad):
    with pytest.raises(OverlayError, match="Overlay 1"):
        apply_overlay(SPEC, bad)
