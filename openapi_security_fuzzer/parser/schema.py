"""Schema inspection helpers used by the graph builder and mutation engine.

These helpers understand the subset of JSON Schema that OpenAPI 3.0/3.1 uses in
practice: primitives, enums, arrays, objects, nullable unions, allOf merges and
oneOf/anyOf alternatives. Unsupported constructs degrade to the "any" type
instead of raising, so one unusual schema never blocks a whole scan.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from .refs import CIRCULAR_KEY

IDENTIFIER_PATTERN = re.compile(r"^(id|uuid|key|[A-Za-z0-9]+_id|[A-Za-z0-9]+Id)$")
PRIMITIVE_TYPES = ("integer", "number", "string", "boolean", "array", "object")


@dataclass(frozen=True)
class LeafField:
    """A mutable scalar field inside a request body or parameter list."""

    name: str
    pointer: str
    schema: dict[str, Any]
    location: str = "body"


@dataclass(frozen=True)
class IdentifierField:
    """An identifier field that can be harvested from a response body."""

    name: str
    pointer: str
    type: str


def _merge_all_of(schema: dict[str, Any]) -> dict[str, Any]:
    if "allOf" not in schema or not isinstance(schema["allOf"], list):
        return schema
    merged: dict[str, Any] = {key: value for key, value in schema.items() if key != "allOf"}
    properties: dict[str, Any] = dict(merged.get("properties") or {})
    required: list[str] = list(merged.get("required") or [])
    for part in schema["allOf"]:
        if not isinstance(part, dict):
            continue
        part = _merge_all_of(part)
        properties.update(part.get("properties") or {})
        for name in part.get("required") or []:
            if name not in required:
                required.append(name)
        for key, value in part.items():
            if key in ("properties", "required", "allOf"):
                continue
            merged.setdefault(key, value)
    if properties:
        merged["properties"] = properties
    if required:
        merged["required"] = required
    return merged


def normalize_schema(schema: Any) -> dict[str, Any]:
    """Return a schema dictionary with allOf merged and circular markers mapped."""

    if not isinstance(schema, dict):
        return {}
    if CIRCULAR_KEY in schema:
        return {"type": "object", "x-circular": schema[CIRCULAR_KEY]}
    normalized = _merge_all_of(copy.deepcopy(schema))
    if "oneOf" in normalized or "anyOf" in normalized:
        alternatives = normalized.get("oneOf") or normalized.get("anyOf") or []
        for option in alternatives:
            candidate = normalize_schema(option)
            if candidate and candidate.get("type") not in (None, "null"):
                for key, value in normalized.items():
                    if key not in ("oneOf", "anyOf"):
                        candidate.setdefault(key, value)
                return candidate
    return normalized


def schema_type(schema: Any) -> str:
    """Infer one of integer/number/string/boolean/array/object/any."""

    if not isinstance(schema, dict) or not schema:
        return "any"
    if CIRCULAR_KEY in schema:
        return "object"
    normalized = normalize_schema(schema)
    declared = normalized.get("type")
    if isinstance(declared, list):
        for option in declared:
            if option in PRIMITIVE_TYPES:
                return option
    if isinstance(declared, str) and declared in PRIMITIVE_TYPES:
        return declared
    if declared == "null":
        return "null"
    if "properties" in normalized or "additionalProperties" in normalized:
        return "object"
    if "items" in normalized or "prefixItems" in normalized:
        return "array"
    for key in ("enum", "const"):
        if key in normalized and normalized[key] is not None:
            values = normalized[key] if key == "enum" else [normalized[key]]
            if isinstance(values, list) and values:
                return _value_type(values[0])
    return "any"


def _value_type(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "any"


def schema_format(schema: Any) -> str | None:
    normalized = normalize_schema(schema)
    value = normalized.get("format")
    return value if isinstance(value, str) else None


def schema_title(schema: Any) -> str | None:
    normalized = normalize_schema(schema)
    title = normalized.get("title")
    return title if isinstance(title, str) else None


def _format_example(fmt: str | None) -> str:
    return {
        "email": "probe@example.com",
        "uuid": "00000000-0000-4000-8000-000000000000",
        "date": "2024-01-01",
        "date-time": "2024-01-01T00:00:00Z",
        "uri": "https://example.com/probe",
        "url": "https://example.com/probe",
        "byte": "cHJvYmU=",
        "password": "probe-password",
        "hostname": "example.com",
        "ipv4": "127.0.0.1",
        "ipv6": "::1",
    }.get(fmt or "", "probe")


def example_value(schema: Any, *, name: str = "value", depth: int = 0) -> Any:
    """Produce a benign, schema-valid example for a value."""

    if not isinstance(schema, dict) or not schema or depth > 5:
        return "probe"
    normalized = normalize_schema(schema)
    for key in ("example", "default"):
        if key in normalized:
            return copy.deepcopy(normalized[key])
    if "const" in normalized:
        return copy.deepcopy(normalized["const"])
    enum = normalized.get("enum")
    if isinstance(enum, list) and enum:
        for option in enum:
            if option is not None:
                return copy.deepcopy(option)
    kind = schema_type(normalized)
    if kind == "integer":
        minimum = normalized.get("minimum")
        if isinstance(minimum, (int, float)) and float(minimum).is_integer() and minimum >= 0:
            return int(minimum)
        return 1
    if kind == "number":
        minimum = normalized.get("minimum")
        if isinstance(minimum, (int, float)):
            return float(minimum)
        return 1.0
    if kind == "boolean":
        return True
    if kind == "null":
        return None
    if kind == "string":
        min_length = normalized.get("minLength")
        if isinstance(min_length, int) and min_length > 0:
            return "p" * min_length
        return _format_example(schema_format(normalized))
    if kind == "array":
        min_items = normalized.get("minItems")
        item_schema = normalized.get("items")
        if isinstance(min_items, int) and min_items > 0:
            return [example_value(item_schema, name=name, depth=depth + 1) for _ in range(min_items)]
        return []
    if kind == "object":
        properties = normalized.get("properties")
        if not isinstance(properties, dict):
            return {}
        required = normalized.get("required")
        names = list(properties.keys())
        if isinstance(required, list) and required:
            names = [item for item in names if item in required]
        return {
            key: example_value(properties[key], name=key, depth=depth + 1)
            for key in names
            if key in properties
        }
    return "probe"


def iter_leaf_fields(
    schema: Any,
    *,
    pointer: str = "",
    max_depth: int = 2,
    _depth: int = 0,
    include_composites: bool = False,
) -> Iterator[LeafField]:
    """Yield object fields addressable by JSON pointer.

    Scalars and enums are always yielded. With include_composites=True the
    array/object properties themselves are yielded as well, so type-confusion
    mutations can replace a whole collection or nested object.
    """

    normalized = normalize_schema(schema)
    properties = normalized.get("properties")
    if not isinstance(properties, dict):
        return
    for name, child in properties.items():
        child_pointer = pointer + "/" + str(name).replace("~", "~0").replace("/", "~1")
        normalized_child = normalize_schema(child)
        child_type = schema_type(normalized_child)
        if child_type in ("string", "integer", "number", "boolean") or "enum" in normalized_child:
            yield LeafField(name=str(name), pointer=child_pointer, schema=normalized_child)
        elif child_type in ("array", "object"):
            if include_composites:
                yield LeafField(name=str(name), pointer=child_pointer, schema=normalized_child)
            if child_type == "object" and _depth < max_depth:
                yield from iter_leaf_fields(
                    normalized_child,
                    pointer=child_pointer,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    include_composites=include_composites,
                )


def identifier_candidates(schema: Any, *, _prefix: str = "", _depth: int = 0) -> list[IdentifierField]:
    """Find identifier-shaped properties in a response schema."""

    normalized = normalize_schema(schema)
    properties = normalized.get("properties")
    if not isinstance(properties, dict):
        return []
    found: list[IdentifierField] = []
    for name, child in properties.items():
        normalized_child = normalize_schema(child)
        pointer = _prefix + "/" + str(name).replace("~", "~0").replace("/", "~1")
        if IDENTIFIER_PATTERN.match(str(name)):
            kind = schema_type(normalized_child)
            if kind in ("integer", "number", "string", "any"):
                found.append(IdentifierField(name=str(name), pointer=pointer, type=kind))
        if _depth < 1:
            found.extend(
                identifier_candidates(normalized_child, _prefix=pointer, _depth=_depth + 1)
            )
    found.sort(key=lambda item: (0 if item.name.lower() == "id" else 1, item.pointer))
    return found


def pointer_get(data: Any, pointer: str) -> Any:
    """Read a JSON pointer from a decoded response body."""

    if pointer in ("", "/"):
        return data
    current = data
    for raw_token in pointer.lstrip("/").split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list):
            try:
                current = current[int(token)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return current


def pointer_set(data: Any, pointer: str, value: Any) -> Any:
    """Return a deep copy of data with the pointer replaced."""

    result = copy.deepcopy(data)
    tokens = [token.replace("~1", "/").replace("~0", "~") for token in pointer.lstrip("/").split("/")]
    if not tokens or tokens == [""]:
        return value
    current = result
    for token in tokens[:-1]:
        if isinstance(current, list):
            index = int(token)
            current = current[index]
        else:
            if token not in current or not isinstance(current[token], (dict, list)):
                current[token] = {}
            current = current[token]
    last = tokens[-1]
    if isinstance(current, list):
        current[int(last)] = value
    else:
        current[last] = value
    return result


def enum_values(schema: Any) -> list[Any]:
    """Return declared enum/const values, if any."""

    normalized = normalize_schema(schema)
    enum = normalized.get("enum")
    if isinstance(enum, list):
        return list(enum)
    if "const" in normalized:
        return [normalized["const"]]
    return []


def required_fields(schema: Any) -> list[str]:
    normalized = normalize_schema(schema)
    required = normalized.get("required")
    if isinstance(required, list):
        return [str(item) for item in required]
    return []


def property_schema(schema: Any, name: str) -> dict[str, Any]:
    normalized = normalize_schema(schema)
    properties = normalized.get("properties")
    if isinstance(properties, dict) and name in properties:
        return normalize_schema(properties[name])
    return {}


def response_json_schema(operation: dict[str, Any], status: str) -> dict[str, Any]:
    """Extract the first JSON schema for a given response status."""

    responses = operation.get("responses")
    if not isinstance(responses, dict):
        return {}
    response = responses.get(status)
    if not isinstance(response, dict):
        return {}
    content = response.get("content")
    if not isinstance(content, dict):
        return {}
    for media_type in ("application/json", "application/problem+json", "application/*+json", "*/*"):
        media = content.get(media_type)
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            return media["schema"]
    for media in content.values():
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            return media["schema"]
    return {}
