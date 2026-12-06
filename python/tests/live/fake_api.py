"""A tiny API for the dev stack: the petstore spec at /openapi.json, two keys, each with its own pets."""

import json
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

SPEC = json.loads((Path(__file__).parent / "petstore.json").read_text())
PETS = {"key-anna": [{"id": "p1", "name": "Rex"}], "key-bob": [{"id": "p2", "name": "Tom"}]}


def who(request: Request):
    """The API key of the request, when it is one the fake knows; else None."""
    return request.headers.get("x-api-key") if request.headers.get("x-api-key") in PETS else None


async def spec(_: Request):
    """The fake's OpenAPI spec."""
    return JSONResponse(SPEC)


async def me(request: Request):
    """Which key this is: what a login form's key is checked against."""
    key = who(request)
    return JSONResponse({"key": key}) if key else JSONResponse({"code": "BAD_KEY"}, status_code=401)


async def pets(request: Request):
    """The pets of the key's owner."""
    key = who(request)
    return JSONResponse(PETS[key]) if key else JSONResponse({"message": "bad key"}, status_code=401)


async def health(_: Request):
    """The healthcheck."""
    return Response("ok")


app = Starlette(routes=[Route("/openapi.json", spec), Route("/api/me", me), Route("/api/pets", pets), Route("/health", health)])

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")
