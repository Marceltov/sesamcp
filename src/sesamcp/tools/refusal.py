"""The app's 401 and 403 as errors that say what to do, instead of a bare HTTP error."""

import httpx2
from fastmcp.exceptions import ToolError


def message(response: httpx2.Response) -> str:
    """The app's own reason for an error answer, when it gives one."""
    try:
        body = response.json()
    except ValueError:
        return response.text[:300] or f"HTTP {response.status_code}"
    if isinstance(body, dict):
        return str(body.get("message") or body.get("detail") or body.get("error") or body)
    return str(body)


def refusal_hook(service_name: str, api_prefix: str = "", permission_hint: str | None = None):
    """An httpx2 response hook: 401 means the credential is gone (sign in again), 403 that it lacks a
    permission (widen it, or sign in with one that has it). `permission_hint` says where in the app,
    e.g. "Settings, API keys"."""
    where = f"{service_name} ({permission_hint})" if permission_hint else service_name
    async def explain(response: httpx2.Response) -> None:
        if response.status_code not in (401, 403):
            return
        await response.aread()
        request = response.request
        what = f"{request.method} {request.url.path.removeprefix(api_prefix)}"
        if response.status_code == 401:
            raise ToolError(f"{service_name} no longer accepts this login ({what}): it was revoked or expired. "
                            "The person has to sign in again (reconnect the connector).")
        raise ToolError(f"{service_name} refused {what} (HTTP 403): {message(response)}. The person's login "
                        f"lacks the permission for this; they can widen it in {where} or sign in "
                        "again with one that has it.")
    return explain
