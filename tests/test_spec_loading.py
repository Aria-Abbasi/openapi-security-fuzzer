"""OpenAPI loading and local reference resolution."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from openapi_security_fuzzer.errors import (
    ExternalRefError,
    RefResolutionError,
    SpecLoadError,
)
from openapi_security_fuzzer.parser.loader import load_document
from openapi_security_fuzzer.parser.refs import CIRCULAR_KEY, RefResolver, iter_refs


def base_document(**components: object) -> dict:
    return {
        "openapi": "3.1.0",
        "info": {"title": "refs", "version": "1.0.0"},
        "paths": {},
        "components": {"schemas": components},
    }


def test_load_json_path_and_yaml_text_equivalence(tmp_path: Path) -> None:
    document = base_document(Thing={"type": "object", "properties": {"id": {"type": "integer"}}})
    path = tmp_path / "spec.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    from_path = load_document(path)
    from_yaml = load_document(path.read_text(encoding="utf-8"))
    from_json = load_document(json.dumps(document))
    assert from_path == from_yaml == from_json
    assert from_json["openapi"] == "3.1.0"


def test_rejects_swagger_two_and_missing_version() -> None:
    with pytest.raises(SpecLoadError) as swagger:
        load_document({"swagger": "2.0", "info": {"title": "x", "version": "1"}, "paths": {}})
    assert "Swagger" in swagger.value.message
    with pytest.raises(SpecLoadError):
        load_document({"info": {"title": "x", "version": "1"}, "paths": {}})
    with pytest.raises(SpecLoadError):
        load_document("not: [valid")


def test_nested_and_chained_references_resolve() -> None:
    document = base_document(
        Id={"type": "string"},
        Base={
            "type": "object",
            "properties": {"id": {"$ref": "#/components/schemas/Id"}},
        },
        Wrapper={
            "type": "object",
            "properties": {"item": {"$ref": "#/components/schemas/Base"}},
        },
        ChainA={"$ref": "#/components/schemas/ChainB"},
        ChainB={"$ref": "#/components/schemas/ChainC"},
        ChainC={"type": "integer"},
    )
    resolver = RefResolver(document)
    resolved = resolver.resolve()
    wrapper = resolved["components"]["schemas"]["Wrapper"]
    assert wrapper["properties"]["item"]["properties"]["id"]["type"] == "string"
    assert resolved["components"]["schemas"]["ChainA"] == {"type": "integer"}
    assert resolver.resolved_refs >= 4
    assert resolver.errors == []


def test_circular_reference_is_guarded_and_recorded() -> None:
    document = base_document(
        Node={
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "children": {
                    "type": "array",
                    "items": {"$ref": "#/components/schemas/Node"},
                },
            },
        }
    )
    resolver = RefResolver(document)
    resolved = resolver.resolve()
    node = resolved["components"]["schemas"]["Node"]
    child = node["properties"]["children"]["items"]
    assert child["properties"]["name"] == {"type": "string"}
    nested = child["properties"]["children"]["items"]
    assert nested[CIRCULAR_KEY] == "#/components/schemas/Node"
    assert resolver.circular_refs == ["#/components/schemas/Node"]


def test_reference_pointer_escapes_and_url_encoding() -> None:
    document = base_document()
    document["components"]["schemas"]["a/b"] = {"type": "boolean"}
    document["components"]["schemas"]["a~b"] = {"type": "integer"}
    document["components"]["schemas"]["space name"] = {"type": "string"}
    resolver = RefResolver(document)
    assert resolver.resolve_pointer("#/components/schemas/a~1b") == {"type": "boolean"}
    assert resolver.resolve_pointer("#/components/schemas/a~0b") == {"type": "integer"}
    assert resolver.resolve_pointer("#/components/schemas/space%20name") == {"type": "string"}
    assert resolver.resolve_pointer("#") == document


def test_missing_reference_is_collected_or_raised() -> None:
    document = base_document(Broken={"$ref": "#/components/schemas/Absent"})
    lenient = RefResolver(document, strict=False)
    resolved = lenient.resolve()
    assert resolved["components"]["schemas"]["Broken"] == {"$unresolved": "#/components/schemas/Absent"}
    assert any("does not resolve" in error for error in lenient.errors)
    with pytest.raises(RefResolutionError):
        RefResolver(document, strict=True).resolve()


def test_external_reference_is_rejected() -> None:
    document = base_document(External={"$ref": "https://example.com/schema.json"})
    with pytest.raises(ExternalRefError):
        RefResolver(document, strict=True).resolve()
    lenient = RefResolver(document, strict=False).resolve()
    assert lenient["components"]["schemas"]["External"]["$unresolved"] == "https://example.com/schema.json"


def test_iter_refs_enumerates_references() -> None:
    document = base_document(
        A={"$ref": "#/components/schemas/B"},
        B={"type": "object", "properties": {"c": {"$ref": "#/components/schemas/C"}}},
        C={"type": "string"},
    )
    assert sorted(iter_refs(document)) == [
        "#/components/schemas/B",
        "#/components/schemas/C",
    ]


def test_pointer_helpers_round_trip() -> None:
    from openapi_security_fuzzer.parser.schema import pointer_get, pointer_set

    payload = {"data": {"items": [{"id": 7, "name": "seven"}]}}
    assert pointer_get(payload, "/data/items/0/name") == "seven"
    assert pointer_get(payload, "/missing") is None
    updated = pointer_set(payload, "/data/items/0/name", "changed")
    assert updated["data"]["items"][0]["name"] == "changed"
    assert payload["data"]["items"][0]["name"] == "seven"


def test_missing_file_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(SpecLoadError) as exc:
        load_document(tmp_path / "absent.json")
    assert "not found" in exc.value.message


def test_rejects_non_mapping_document() -> None:
    with pytest.raises(SpecLoadError):
        load_document("[1, 2, 3]")
