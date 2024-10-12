"""Shared fixtures: the bundled target, hardened controls and synthetic bugs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse

from openapi_security_fuzzer.findings import Finding, make_finding
from openapi_security_fuzzer.http import Identity
from openapi_security_fuzzer.parser.loader import load_document
from openapi_security_fuzzer.parser.openapi_graph import OpenAPIGraph, build_graph
from openapi_security_fuzzer.sample_target.app import create_app

ROOT = Path(__file__).resolve().parents[1]
SPEC_PATH = ROOT / "sample_target" / "openapi.json"
PACKAGE_SPEC_PATH = ROOT / "openapi_security_fuzzer" / "sample_target" / "openapi.json"
ALICE_PASSWORD = "alice-password"
BOB_PASSWORD = "bob-password"


def bearer_user(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def unauthorized() -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={"error": {"code": "missing_token", "message": "bearer token required"}},
    )


def forbidden() -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={"error": {"code": "forbidden", "message": "object ownership check failed"}},
    )


async def login(client: httpx.AsyncClient, username: str) -> str:
    password = ALICE_PASSWORD if username == "alice" else BOB_PASSWORD
    response = await client.post(
        "/auth/token", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


@pytest.fixture
def sample_spec() -> dict[str, Any]:
    return load_document(SPEC_PATH)


@pytest.fixture
def sample_graph(sample_spec: dict[str, Any]) -> OpenAPIGraph:
    return build_graph(sample_spec)


@pytest.fixture
def sample_app(tmp_path: Path) -> FastAPI:
    return create_app(db_path=tmp_path / "target.db", secret="unit-test-secret")


@pytest.fixture
def target_transport(sample_app: FastAPI) -> httpx.ASGITransport:
    return httpx.ASGITransport(app=sample_app)


@pytest.fixture
async def target_client(sample_app: FastAPI):
    transport = httpx.ASGITransport(app=sample_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://target") as client:
        yield client


@pytest.fixture
async def tokens(target_client: httpx.AsyncClient) -> dict[str, str]:
    return {
        "alice": await login(target_client, "alice"),
        "bob": await login(target_client, "bob"),
    }


@pytest.fixture
async def identities(tokens: dict[str, str]) -> list[Identity]:
    return [
        Identity("alice", {"Authorization": f"Bearer {tokens['alice']}"}),
        Identity("bob", {"Authorization": f"Bearer {tokens['bob']}"}),
    ]


@pytest.fixture
def finding_factory():
    def factory(**overrides: Any) -> Finding:
        payload: dict[str, Any] = {
            "rule_id": "bola-idor",
            "method": "GET",
            "path": "/items/{item_id}",
            "operation_id": "read_item",
            "identity": "bob",
            "parameter": "item_id",
            "location": "path",
            "description": "Identity bob replayed a resource owned by alice.",
            "confidence": "high",
            "evidence": [],
        }
        payload.update(overrides)
        return make_finding(payload.pop("rule_id"), **payload)

    return factory


@pytest.fixture
def hardened_app() -> FastAPI:
    """An ownership-checking twin of the demo item routes."""

    app = FastAPI(title="hardened control")
    state: dict[str, Any] = {"next_id": 1, "items": {}}

    def user_or_error(authorization: str | None) -> tuple[str | None, JSONResponse | None]:
        username = bearer_user(authorization)
        if username is None:
            return None, unauthorized()
        return username, None

    @app.post("/items")
    async def create_item(payload: dict[str, Any], authorization: str | None = Header(default=None)):
        username, error = user_or_error(authorization)
        if error is not None:
            return error
        item_id = state["next_id"]
        state["next_id"] += 1
        item = {
            "id": item_id,
            "name": str(payload.get("name", "item")),
            "price": int(payload.get("price", 0)),
            "owner": username,
        }
        state["items"][item_id] = item
        return JSONResponse(status_code=201, content=item)

    @app.get("/items/{item_id}")
    async def read_item(item_id: int, authorization: str | None = Header(default=None)):
        username, error = user_or_error(authorization)
        if error is not None:
            return error
        item = state["items"].get(item_id)
        if item is None:
            return JSONResponse(status_code=404, content={"error": {"code": "not_found"}})
        if item["owner"] != username:
            return forbidden()
        return item

    @app.put("/items/{item_id}")
    async def update_item(
        item_id: int, payload: dict[str, Any], authorization: str | None = Header(default=None)
    ):
        username, error = user_or_error(authorization)
        if error is not None:
            return error
        item = state["items"].get(item_id)
        if item is None:
            return JSONResponse(status_code=404, content={"error": {"code": "not_found"}})
        if item["owner"] != username:
            return forbidden()
        item.update(payload)
        return item

    @app.delete("/items/{item_id}")
    async def delete_item(item_id: int, authorization: str | None = Header(default=None)):
        username, error = user_or_error(authorization)
        if error is not None:
            return error
        item = state["items"].get(item_id)
        if item is None:
            return JSONResponse(status_code=404, content={"error": {"code": "not_found"}})
        if item["owner"] != username:
            return forbidden()
        del state["items"][item_id]
        return JSONResponse(status_code=204, content=None)

    return app


@pytest.fixture
def hardened_identities() -> list[Identity]:
    return [
        Identity("alice", {"Authorization": "Bearer alice"}),
        Identity("bob", {"Authorization": "Bearer bob"}),
    ]


HARDENED_INJECTION_SPEC: dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {"title": "hardened injection control", "version": "1.0.0"},
    "paths": {
        "/search": {
            "get": {
                "operationId": "search",
                "parameters": [
                    {
                        "name": "q",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {
                    "200": {
                        "description": "matches",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "results": {
                                            "type": "array",
                                            "items": {"type": "object"},
                                        },
                                        "count": {"type": "integer"},
                                    },
                                }
                            }
                        },
                    }
                },
            }
        },
        "/preview": {
            "post": {
                "operationId": "preview",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/PreviewRequest"}
                        }
                    },
                },
                "responses": {
                    "200": {
                        "description": "rendered",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/PreviewResponse"}
                            }
                        },
                    }
                },
            }
        },
    },
    "components": {
        "schemas": {
            "PreviewRequest": {
                "type": "object",
                "required": ["template"],
                "properties": {"template": {"type": "string"}},
            },
            "PreviewResponse": {
                "type": "object",
                "properties": {"rendered": {"type": "string"}},
            },
        }
    },
}


@pytest.fixture
def hardened_injection_app() -> FastAPI:
    app = FastAPI(title="hardened injection control")
    rows = [
        {"id": 1, "name": "widget", "owner": "alice"},
        {"id": 2, "name": "gadget", "owner": "alice"},
        {"id": 3, "name": "secret orb", "owner": "bob"},
    ]

    @app.get("/search")
    async def search(q: str, authorization: str | None = Header(default=None)):
        username = bearer_user(authorization)
        if username is None:
            return unauthorized()
        needle = q.lower()
        results = [
            row
            for row in rows
            if row["owner"] == username and needle in row["name"].lower()
        ]
        return {"results": results, "count": len(results)}

    @app.post("/preview")
    async def preview(payload: dict[str, Any], authorization: str | None = Header(default=None)):
        username = bearer_user(authorization)
        if username is None:
            return unauthorized()
        return {"rendered": str(payload.get("template", ""))}

    return app


@pytest.fixture
def hardened_injection_spec() -> dict[str, Any]:
    return json.loads(json.dumps(HARDENED_INJECTION_SPEC))


NOSQLI_SPEC: dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {"title": "nosqli control", "version": "1.0.0"},
    "paths": {
        "/documents": {
            "post": {
                "operationId": "documents",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["owner"],
                                "properties": {"owner": {"type": "string"}},
                            }
                        }
                    },
                },
                "responses": {
                    "200": {
                        "description": "documents",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "documents": {
                                            "type": "array",
                                            "items": {"type": "object"},
                                        },
                                        "count": {"type": "integer"},
                                    },
                                }
                            }
                        },
                    }
                },
            }
        }
    },
}

NOSQLI_DOCUMENTS = [
    {"id": 1, "owner": "alice", "title": "alpha"},
    {"id": 2, "owner": "alice", "title": "beta"},
    {"id": 3, "owner": "bob", "title": "gamma"},
    {"id": 4, "owner": "bob", "title": "delta"},
    {"id": 5, "owner": "carol", "title": "epsilon"},
]


@pytest.fixture
def nosqli_app() -> FastAPI:
    app = FastAPI(title="nosqli control")

    @app.post("/documents")
    async def documents(payload: dict[str, Any], authorization: str | None = Header(default=None)):
        username = bearer_user(authorization)
        if username is None:
            return unauthorized()
        owner = payload.get("owner")
        if isinstance(owner, dict):
            documents = list(NOSQLI_DOCUMENTS)
        else:
            documents = [doc for doc in NOSQLI_DOCUMENTS if doc["owner"] == owner]
        return {"documents": documents, "count": len(documents)}

    return app


@pytest.fixture
def nosqli_spec() -> dict[str, Any]:
    return json.loads(json.dumps(NOSQLI_SPEC))


MASS_ASSIGNMENT_SPEC: dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {"title": "mass assignment control", "version": "1.0.0"},
    "paths": {
        "/profile": {
            "post": {
                "operationId": "update_profile",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["name"],
                                "properties": {"name": {"type": "string"}},
                            }
                        }
                    },
                },
                "responses": {
                    "200": {
                        "description": "profile",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "name": {"type": "string"},
                                        "role": {"type": "string"},
                                    },
                                }
                            }
                        },
                    }
                },
            }
        }
    },
}


@pytest.fixture
def mass_assignment_app() -> FastAPI:
    app = FastAPI(title="mass assignment control")

    @app.post("/profile")
    async def profile(payload: dict[str, Any], authorization: str | None = Header(default=None)):
        username = bearer_user(authorization)
        if username is None:
            return unauthorized()
        record = {"name": str(payload.get("name", "")), "role": "user"}
        record.update({key: value for key, value in payload.items() if key != "name"})
        return record

    return app


@pytest.fixture
def mass_assignment_spec() -> dict[str, Any]:
    return json.loads(json.dumps(MASS_ASSIGNMENT_SPEC))


@pytest.fixture
async def hardened_control_client(hardened_app: FastAPI):
    transport = httpx.ASGITransport(app=hardened_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://hardened") as client:
        yield client


@pytest.fixture
def request_context() -> dict[str, Any]:
    return {"client": None, "request": None}
