"""Producer-consumer graph construction and execution ordering."""

from __future__ import annotations

import json
from typing import Any

import pytest

from openapi_security_fuzzer.parser.openapi_graph import (
    Edge,
    OpenAPIGraph,
    Operation,
    Parameter,
    _execution_order,
    build_graph,
)
from openapi_security_fuzzer.parser.schema import pointer_get


def operation(**overrides: Any) -> Operation:
    defaults: dict[str, Any] = {
        "node_id": "GET /things",
        "method": "GET",
        "path": "/things",
        "operation_id": "list_things",
        "summary": "",
        "tags": (),
        "parameters": (),
        "request_schema": {},
        "responses": {},
        "security": (),
        "deprecated": False,
    }
    defaults.update(overrides)
    return Operation(**defaults)


def test_sample_spec_edges_feed_identifiers_to_item_routes(sample_graph: OpenAPIGraph) -> None:
    assert len(sample_graph.edges) == 3
    targets = {edge.target for edge in sample_graph.edges}
    assert targets == {
        "GET /items/{item_id}",
        "PUT /items/{item_id}",
        "DELETE /items/{item_id}",
    }
    for edge in sample_graph.edges:
        assert edge.source == "POST /items"
        assert edge.parameter == "item_id"
        assert edge.pointer == "/id"
        assert edge.value_type == "integer"
        assert edge.confidence == pytest.approx(1.0)
        assert "same-collection" in edge.signals


def test_execution_order_places_producers_before_consumers(sample_graph: OpenAPIGraph) -> None:
    order = sample_graph.execution_order
    assert len(order) == len(set(order)) == len(sample_graph.operations)
    producer = order.index("POST /items")
    for consumer in ("GET /items/{item_id}", "PUT /items/{item_id}", "DELETE /items/{item_id}"):
        assert producer < order.index(consumer)
    assert sample_graph.cycles == []


def test_graph_serialization_is_json_safe(sample_graph: OpenAPIGraph) -> None:
    payload = sample_graph.to_dict()
    encoded = json.dumps(payload)
    decoded = json.loads(encoded)
    assert decoded["stats"]["operations"] == 10
    assert decoded["stats"]["edges"] == 3
    assert decoded["execution_order"][0] in sample_graph.operations


def test_unrelated_producer_is_not_linked() -> None:
    document = {
        "openapi": "3.1.0",
        "info": {"title": "unrelated", "version": "1.0.0"},
        "paths": {
            "/orders": {
                "post": {
                    "operationId": "create_order",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"type": "object", "properties": {"sku": {"type": "string"}}}
                            }
                        }
                    },
                    "responses": {
                        "201": {
                            "description": "created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "title": "Order",
                                        "type": "object",
                                        "properties": {"id": {"type": "integer"}},
                                    }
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
                        {"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}}
                    ],
                    "responses": {"200": {"description": "item"}},
                }
            },
        },
    }
    graph = build_graph(document)
    assert graph.edges == []


def test_nested_items_identifier_extraction_pointer() -> None:
    document = {
        "openapi": "3.1.0",
        "info": {"title": "nested", "version": "1.0.0"},
        "paths": {
            "/items": {
                "post": {
                    "operationId": "create_item",
                    "responses": {
                        "201": {
                            "description": "wrapped",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "title": "ItemEnvelope",
                                        "type": "object",
                                        "properties": {
                                            "data": {"$ref": "#/components/schemas/Item"}
                                        },
                                    }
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
                        {"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}}
                    ],
                    "responses": {"200": {"description": "item"}},
                }
            },
        },
        "components": {
            "schemas": {
                "Item": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "name": {"type": "string"},
                    },
                }
            }
        },
    }
    graph = build_graph(document)
    assert len(graph.edges) == 1
    edge = graph.edges[0]
    assert edge.pointer == "/data/id"
    operation = graph.operations["POST /items"]
    extracted = operation.extract_identifier({"data": {"id": 41, "name": "thing"}})
    assert extracted is not None
    spec, value = extracted
    assert spec.pointer == "/data/id"
    assert value == 41
    assert pointer_get({"data": {"id": 41}}, spec.pointer) == 41


def test_nested_path_parameter_matches_collection() -> None:
    document = {
        "openapi": "3.1.0",
        "info": {"title": "nested path", "version": "1.0.0"},
        "paths": {
            "/items": {
                "post": {
                    "operationId": "create_item",
                    "responses": {
                        "201": {
                            "description": "item",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "title": "Item",
                                        "type": "object",
                                        "properties": {"id": {"type": "integer"}},
                                    }
                                }
                            },
                        }
                    },
                }
            },
            "/items/{item_id}/reviews/{review_id}": {
                "get": {
                    "operationId": "get_review",
                    "parameters": [
                        {"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}},
                        {"name": "review_id", "in": "path", "required": True, "schema": {"type": "integer"}},
                    ],
                    "responses": {"200": {"description": "review"}},
                }
            },
        },
    }
    graph = build_graph(document)
    assert len(graph.edges) == 1
    assert graph.edges[0].parameter == "item_id"
    assert graph.edges[0].target == "GET /items/{item_id}/reviews/{review_id}"


def test_cycle_handling_keeps_every_node_deterministically() -> None:
    first = operation(node_id="POST /a", method="POST", path="/a")
    second = operation(node_id="POST /b", method="POST", path="/b")
    third = operation(node_id="GET /c", method="GET", path="/c")
    operations = {item.node_id: item for item in (first, second, third)}
    edges = [
        Edge("POST /a", "POST /b", "id", "/id", "integer", 1.0, ("same-collection",)),
        Edge("POST /b", "POST /a", "id", "/id", "integer", 1.0, ("same-collection",)),
    ]
    order, cycles = _execution_order(operations, edges)
    assert order == ["GET /c", "POST /a", "POST /b"]
    assert cycles == ["POST /a", "POST /b"]


def test_operation_requires_auth_and_parameters() -> None:
    op = operation(
        parameters=(
            Parameter("item_id", "path", True, {"type": "integer"}),
            Parameter("verbose", "query", False, {"type": "boolean"}),
        ),
        security=({"HTTPBearer": []},),
    )
    assert op.auth_required is True
    assert [parameter.name for parameter in op.path_parameters] == ["item_id"]
    assert [parameter.name for parameter in op.query_parameters] == ["verbose"]
    assert op.to_dict()["auth_required"] is True
