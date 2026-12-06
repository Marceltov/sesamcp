"""Spec patches as OpenAPI Overlay 1.0 files (https://spec.openapis.org/overlay/v1.0.0.html).

Each action's JSONPath `target` selects nodes of the document; `update` merges into them (into a list it
appends), `remove` deletes them. A target that matches nothing is logged and skipped: the spec of another
release of the app may have been fixed, or renamed the operation.
"""

import copy
import logging
from typing import Any

from jsonpath_ng.ext import parse

log = logging.getLogger("sesamcp")


class OverlayError(ValueError):
    """The overlay can't be applied: not an Overlay 1.0 document, or an action with a bad target."""


def _merge(target: dict, update: dict) -> None:
    for key, value in update.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _merge(target[key], value)
        elif isinstance(value, list) and isinstance(target.get(key), list):
            target[key] = target[key] + copy.deepcopy(value)
        else:
            target[key] = copy.deepcopy(value)


def _remove(matches) -> None:
    # by identity and from the end, so removing one list item doesn't shift the next
    for match in reversed(matches):
        parent = match.context.value
        if isinstance(parent, list):
            parent[:] = [item for item in parent if item is not match.value]
        else:
            for key in [k for k, v in parent.items() if v is match.value and k in match.path.fields]:
                del parent[key]


def apply_overlay(spec: dict, overlay: Any) -> dict:
    """The spec with the overlay's actions applied in order; the input is left as it is."""
    if not isinstance(overlay, dict) or not str(overlay.get("overlay", "")).startswith("1.") or not isinstance(overlay.get("actions"), list):
        raise OverlayError("not an OpenAPI Overlay 1.x document (overlay, actions)")
    spec = copy.deepcopy(spec)
    for n, action in enumerate(overlay["actions"], 1):
        target = action.get("target") if isinstance(action, dict) else None
        if not isinstance(target, str):
            raise OverlayError(f"action {n}: no target")
        try:
            matches = parse(target).find(spec)
        except Exception as e:  # jsonpath-ng raises plain Exception for a bad path
            raise OverlayError(f"action {n}: {target!r} is not a JSONPath jsonpath-ng understands: {e}") from None
        remove, update = action.get("remove") is True, action.get("update")
        if not remove and not isinstance(update, (dict, list)):
            raise OverlayError(f"action {n} ({target}): needs remove: true, or an object or list to update with")
        if not matches:
            log.warning("overlay action %d: %s matches nothing in this spec", n, target)
        if remove:
            _remove(matches)
            continue
        for match in matches:
            if isinstance(match.value, list):
                match.value.extend(copy.deepcopy(update if isinstance(update, list) else [update]))
            elif isinstance(match.value, dict) and isinstance(update, dict):
                _merge(match.value, update)
            else:
                raise OverlayError(f"action {n} ({target}): the target is no object or list to merge this into")
    return spec
