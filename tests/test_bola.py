"""BOLA replay detection and false-positive controls."""

from __future__ import annotations

import copy

import httpx
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse

from openapi_security_fuzzer.http import HttpExecutor, Identity
from openapi_security_fuzzer.parser.openapi_graph import build_graph
from openapi_security_fuzzer.scanners.bola_idor import BolaScanner


async def test_bola_scanner_finds_object_level_bypass(sample_graph, target_transport, identities) -> None:
    executor = HttpExecutor(
        "http://target", transport=target_transport, max_requests=200, timeout=5.0
    )
    try:
        result = await BolaScanner(sample_graph, executor, identities).run()
    finally:
        await executor.aclose()
    assert result.errors == []
    assert result.findings
    assert result.replays >= 2
    assert result.created >= 2
    rules = {finding.rule_id for finding in result.findings}
    assert rules == {"bola-idor"}
    get_finding = next(
        finding
        for finding in result.findings
        if finding.method == "GET" and finding.path == "/items/{item_id}"
    )
    assert get_finding.identity == "bob"
    assert get_finding.severity == "critical"
    assert get_finding.confidence == "high"
    assert get_finding.parameter == "item_id"
    labels = {entry["label"] for entry in get_finding.evidence}
    assert any(label.startswith("owner-baseline") for label in labels)
    assert any(label.startswith("replay") for label in labels)
    for entry in get_finding.evidence:
        assert entry["request"]["headers"]["authorization"] == "[redacted]"
        assert entry["response"]["status"] in (200, 201)


async def test_bola_scanner_does_not_flag_ownership_checked_target(
    sample_graph, hardened_app, hardened_identities
) -> None:
    transport = httpx.ASGITransport(app=hardened_app)
    executor = HttpExecutor("http://hardened", transport=transport, max_requests=200)
    try:
        result = await BolaScanner(sample_graph, executor, hardened_identities).run()
    finally:
        await executor.aclose()
    assert result.findings == []
    assert result.errors == []
    assert result.replays >= 1


async def test_bola_scanner_with_one_identity_probes_only_anonymously(
    sample_graph, target_transport, tokens
) -> None:
    executor = HttpExecutor("http://target", transport=target_transport, max_requests=50)
    owner = Identity("alice", {"Authorization": f"Bearer {tokens['alice']}"})
    try:
        result = await BolaScanner(sample_graph, executor, [owner]).run()
    finally:
        await executor.aclose()
    assert result.findings == []
    assert result.replays >= 1
    assert result.skipped == []


async def test_bola_scanner_reports_missing_identity(sample_graph, target_transport) -> None:
    executor = HttpExecutor("http://target", transport=target_transport, max_requests=10)
    try:
        result = await BolaScanner(sample_graph, executor, []).run()
    finally:
        await executor.aclose()
    assert result.findings == []
    assert result.skipped
    assert "no authenticated identity" in result.skipped[0]


async def test_bola_scanner_stops_at_request_budget(sample_graph, target_transport, identities) -> None:
    executor = HttpExecutor("http://target", transport=target_transport, max_requests=2)
    try:
        result = await BolaScanner(sample_graph, executor, identities).run()
    finally:
        await executor.aclose()
    assert result.truncated is True
    assert result.findings == []
    assert result.errors


async def test_bola_scanner_skips_public_consumers(
    sample_spec, target_transport, identities
) -> None:
    spec = copy.deepcopy(sample_spec)
    spec["paths"]["/items/{item_id}"]["get"]["security"] = []
    graph = build_graph(spec)
    executor = HttpExecutor("http://target", transport=target_transport, max_requests=100)
    try:
        result = await BolaScanner(graph, executor, identities).run()
    finally:
        await executor.aclose()
    assert not any(
        finding.method == "GET" and finding.path == "/items/{item_id}"
        for finding in result.findings
    )
    assert any("does not declare authentication" in message for message in result.skipped)


async def test_bola_scanner_retries_probe_when_names_must_be_unique(identities) -> None:
    app = FastAPI(title="unique names")
    state: dict[str, object] = {"next_id": 1, "items": {}, "names": set()}

    def user(authorization: str | None) -> str | None:
        if not authorization or not authorization.lower().startswith("bearer "):
            return None
        return authorization.split(" ", 1)[1]

    @app.post("/items")
    async def create_item(payload: dict, authorization: str | None = Header(default=None)):
        username = user(authorization)
        if username is None:
            return JSONResponse(status_code=401, content={"error": {"code": "missing_token"}})
        name = str(payload.get("name", "item"))
        names = state["names"]
        assert isinstance(names, set)
        if name in names:
            return JSONResponse(status_code=409, content={"error": {"code": "duplicate_name"}})
        names.add(name)
        items = state["items"]
        assert isinstance(items, dict)
        item_id = int(state["next_id"])
        state["next_id"] = item_id + 1
        item = {
            "id": item_id,
            "name": name,
            "description": str(payload.get("description", "")),
            "price": int(payload.get("price", 0)),
            "owner": username,
        }
        items[item_id] = item
        return JSONResponse(status_code=201, content=item)

    @app.get("/items/{item_id}")
    async def read_item(item_id: int, authorization: str | None = Header(default=None)):
        if user(authorization) is None:
            return JSONResponse(status_code=401, content={"error": {"code": "missing_token"}})
        items = state["items"]
        assert isinstance(items, dict)
        item = items.get(item_id)
        if item is None:
            return JSONResponse(status_code=404, content={"error": {"code": "not_found"}})
        return item

    spec = {
        "openapi": "3.1.0",
        "info": {"title": "unique names", "version": "1.0.0"},
        "security": [{"HTTPBearer": []}],
        "paths": {
            "/items": {
                "post": {
                    "operationId": "create_item",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/ItemCreate"}
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "created",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Item"}
                                }
                            },
                        }
                    },
                }
            },
            "/items/{item_id}": {
                "get": {
                    "operationId": "read_item",
                    "parameters": [
                        {
                            "name": "item_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "item",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Item"}
                                }
                            },
                        }
                    },
                }
            },
        },
        "components": {
            "schemas": {
                "ItemCreate": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {
                        "name": {"type": "string"},
                        "description": {"type": "string"},
                        "price": {"type": "integer"},
                    },
                },
                "Item": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "name": {"type": "string"},
                        "description": {"type": "string"},
                        "price": {"type": "integer"},
                        "owner": {"type": "string"},
                    },
                },
            }
        },
    }
    graph = build_graph(spec)
    executor = HttpExecutor(
        "http://unique", transport=httpx.ASGITransport(app=app), max_requests=100
    )
    try:
        result = await BolaScanner(graph, executor, identities).run()
    finally:
        await executor.aclose()
    findings = [
        finding
        for finding in result.findings
        if finding.method == "GET" and finding.path == "/items/{item_id}"
    ]
    assert findings
    assert findings[0].severity == "critical"
    assert result.created >= 3


async def test_bola_scanner_handles_unreachable_target(sample_graph, identities) -> None:
    executor = HttpExecutor("http://127.0.0.1:9", max_requests=5, timeout=0.5)
    try:
        result = await BolaScanner(sample_graph, executor, identities).run()
    finally:
        await executor.aclose()
    assert result.findings == []
    assert result.truncated is False
