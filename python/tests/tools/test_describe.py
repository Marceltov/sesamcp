from types import SimpleNamespace

import httpx2
import pytest
from fastmcp.exceptions import ToolError
from sesamcp.tools.describe import tool_annotations, tool_description
from sesamcp.tools.refusal import refusal_hook


def route(method, path, params=()):
    """A route with this method, path and parameters."""
    return SimpleNamespace(method=method, path=path, parameters=[SimpleNamespace(name=p) for p in params])


def test_annotations_by_method():
    get = tool_annotations("get", "listPets")
    assert get.read_only_hint and not get.destructive_hint and get.idempotent_hint
    assert tool_annotations("DELETE", "deletePet").destructive_hint
    assert tool_annotations("PUT", "adoptPet").destructive_hint
    assert not tool_annotations("PUT", "adoptPet", not_destructive={"adoptPet"}).destructive_hint
    post = tool_annotations("POST", "createPet", open_world={"createPet"})
    assert not post.read_only_hint and not post.idempotent_hint and post.open_world_hint
    assert tool_annotations("POST", "search", read_only={"search"}).read_only_hint
    assert tool_annotations("POST", "wipe", destructive={"wipe"}).destructive_hint


def test_description_leads_with_endpoint_and_notes():
    text = tool_description(route("get", "/pets", ["cursor"]), "listPets", "List pets.", {})
    assert text.startswith("GET /pets\n\nList pets.") and "cursor" in text
    assert "cannot be undone" in tool_description(route("delete", "/pets/{id}"), "deletePet", "", {})


def test_guide_replaces_spec_text():
    text = tool_description(route("get", "/pets"), "listPets", "List pets.", {"listPets": "  Use this first. "})
    assert text == "GET /pets\n\nUse this first."


def response(status, path="/api/pets", body=None):
    """An answer of the app to a GET of `path`."""
    request = httpx2.Request("GET", f"http://app{path}")
    return httpx2.Response(status, json=body or {"message": "nope"}, request=request)


async def test_401_says_reconnect():
    with pytest.raises(ToolError, match="sign in again"):
        await refusal_hook("Pets", "/api")(response(401))


async def test_403_names_the_scope_and_reason():
    with pytest.raises(ToolError, match=r"Pets refused GET /pets \(HTTP 403\): nope"):
        await refusal_hook("Pets", "/api")(response(403))


async def test_other_status_passes():
    assert await refusal_hook("Pets")(response(404)) is None


def test_every_delete_gets_hint_and_note_whatever_its_name():
    assert tool_annotations("DELETE", "removeX").destructive_hint
    assert "cannot be undone" in tool_description(route("delete", "/x/{id}"), "removeX", "", {})


def test_a_delete_listed_as_not_destructive_gets_neither():
    assert not tool_annotations("DELETE", "deleteTagLink", not_destructive={"deleteTagLink"}).destructive_hint
    assert "cannot be undone" not in tool_description(route("delete", "/x/{id}"), "deleteTagLink", "", {}, not_destructive={"deleteTagLink"})


def test_describer_uses_one_list_for_hint_and_note():
    from fastmcp.server.providers.openapi import OpenAPITool
    from sesamcp.tools.describe import describer

    for names, expected in (((), True), (("detachTags",), False)):
        tool = OpenAPITool.model_construct(name="detachTags", description="Detach.")
        describer(not_destructive=names)(route("delete", "/b/{id}/tags"), tool)
        assert tool.annotations.destructive_hint is expected
        assert ("cannot be undone" in tool.description) is expected


async def test_403_names_where_to_widen():
    with pytest.raises(ToolError, match=r"widen it in Pets \(Settings, API keys\)"):
        await refusal_hook("Pets", "/api", permission_hint="Settings, API keys")(response(403))


@pytest.mark.parametrize(
    "guide,expected",
    [
        ("Delete it for good.", "Delete it for good.\n\nDeletes permanently; this cannot be undone."),
        ("Delete it. Cannot be undone.", "Delete it. Cannot be undone."),
    ],
)
def test_a_guide_for_a_delete_gets_the_note_once(guide, expected):
    from types import SimpleNamespace

    from sesamcp.tools.describe import tool_description

    route = SimpleNamespace(method="DELETE", path="/pets/{id}", parameters=[])
    assert tool_description(route, "deletePet", "", {"deletePet": guide}).endswith(expected)
    kept = tool_description(route, "deletePet", "", {"deletePet": "Unlink it."}, not_destructive=("deletePet",))
    assert kept.endswith("Unlink it.")
