"""Schema-aware mutation generation.

Mutations are derived from the JSON Schema of each parameter or body field, so
an integer field receives numeric boundary values, a string field receives
length and encoding edge cases, and a boolean field receives boolean
confusions. Injection probes are selected with a per-field random generator
seeded from (scan seed, node id, field, location), which makes a run fully
reproducible regardless of operation ordering.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from ..parser.openapi_graph import OpenAPIGraph, Operation
from ..parser.schema import (
    enum_values,
    example_value,
    iter_leaf_fields,
    normalize_schema,
    schema_format,
    schema_type,
)
from .payloads import (
    EXTRA_FIELDS,
    INT32_MAX,
    INT32_MIN,
    INT64_MAX,
    INT64_MIN,
    PAYLOAD_FAMILIES,
    Payload,
)

BOUNDARY = "boundary"
TYPE_CONFUSION = "type_confusion"
INJECTION = "injection"
MASS_ASSIGNMENT = "mass_assignment"
CATEGORIES = (BOUNDARY, TYPE_CONFUSION, INJECTION, MASS_ASSIGNMENT)
LONG_STRING_LENGTH = 4096


@dataclass(frozen=True)
class Mutation:
    """A single field mutation with enough metadata to replay it."""

    mutation_id: str
    operation_id: str
    method: str
    path: str
    location: str
    field: str
    original: Any
    mutated: Any
    category: str
    mutator: str
    rationale: str
    pointer: str | None = None
    family: str | None = None
    payload_label: str | None = None
    expected_marker: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "mutation_id": self.mutation_id,
            "operation_id": self.operation_id,
            "method": self.method,
            "path": self.path,
            "location": self.location,
            "field": self.field,
            "original": self.original,
            "mutated": self.mutated,
            "category": self.category,
            "mutator": self.mutator,
            "rationale": self.rationale,
            "pointer": self.pointer,
            "family": self.family,
            "payload_label": self.payload_label,
            "expected_marker": self.expected_marker,
        }


def _seed_for(seed: int, node_id: str, field: str, location: str) -> int:
    digest = f"{seed}|{node_id}|{field}|{location}".encode()
    return int.from_bytes(hashlib.sha256(digest).digest()[:8], "big")


class MutationEngine:
    """Generate deterministic mutations for operations in a graph."""

    def __init__(
        self,
        seed: int = 1337,
        *,
        max_per_field: int = 16,
        max_total: int = 400,
        payload_families: Iterable[str] = ("sqli", "nosqli", "ssti"),
        extra_fields: Iterable[tuple[str, Any]] = EXTRA_FIELDS,
    ) -> None:
        if max_per_field < 1:
            raise ValueError("max_per_field must be positive")
        if max_total < 1:
            raise ValueError("max_total must be positive")
        unknown = [family for family in payload_families if family not in PAYLOAD_FAMILIES]
        if unknown:
            raise ValueError(f"unknown payload families: {', '.join(unknown)}")
        self.seed = seed
        self.max_per_field = max_per_field
        self.max_total = max_total
        self.payload_families = tuple(payload_families)
        self.extra_fields = tuple(extra_fields)

    def mutations_for_operation(self, operation: Operation) -> list[Mutation]:
        mutations: list[Mutation] = []
        for parameter in operation.query_parameters:
            if parameter.name in ("api_key", "authorization"):
                continue
            kind = schema_type(parameter.schema)
            if kind not in ("string", "integer", "number", "boolean"):
                continue
            original = example_value(parameter.schema, name=parameter.name)
            mutations.extend(
                self._field_mutations(
                    operation,
                    field=parameter.name,
                    location="query",
                    pointer=None,
                    schema=parameter.schema,
                    original=original,
                    allow_injection=kind == "string",
                    allow_nosqli=False,
                )
            )
        for parameter in operation.path_parameters:
            kind = schema_type(parameter.schema)
            if kind not in ("integer", "number"):
                continue
            original = example_value(parameter.schema, name=parameter.name)
            mutations.extend(
                self._field_mutations(
                    operation,
                    field=parameter.name,
                    location="path",
                    pointer=None,
                    schema=parameter.schema,
                    original=original,
                    allow_injection=False,
                    allow_nosqli=False,
                )[:3]
            )
        request_schema = normalize_schema(operation.request_schema)
        if schema_type(request_schema) == "object":
            leaves = list(
                iter_leaf_fields(request_schema, max_depth=2, include_composites=True)
            )
            for leaf in leaves:
                if leaf.name.lower() in ("password", "token", "secret"):
                    continue
                original = example_value(leaf.schema, name=leaf.name)
                mutations.extend(
                    self._field_mutations(
                        operation,
                        field=leaf.name,
                        location="body",
                        pointer=leaf.pointer,
                        schema=leaf.schema,
                        original=original,
                        allow_injection=True,
                        allow_nosqli=True,
                    )
                )
            mutations.extend(self._mass_assignment_mutations(operation, request_schema))
        unique: dict[tuple[str, str, str], Mutation] = {}
        for mutation in mutations:
            key = (mutation.location, mutation.field, repr(mutation.mutated))
            unique.setdefault(key, mutation)
        result = list(unique.values())[: self.max_total]
        return result

    def mutations_for_graph(self, graph: OpenAPIGraph) -> list[Mutation]:
        mutations: list[Mutation] = []
        for node_id in graph.execution_order:
            mutations.extend(self.mutations_for_operation(graph.operations[node_id]))
            if len(mutations) >= self.max_total:
                break
        return mutations[: self.max_total]

    def _field_mutations(
        self,
        operation: Operation,
        *,
        field: str,
        location: str,
        pointer: str | None,
        schema: dict[str, Any],
        original: Any,
        allow_injection: bool,
        allow_nosqli: bool,
    ) -> list[Mutation]:
        rng = random.Random(_seed_for(self.seed, operation.node_id, field, location))
        generated: list[tuple[str, Any, str, str, str | None, str | None]] = []
        for mutator, value, rationale in self._boundary_values(schema):
            generated.append((BOUNDARY, value, mutator, rationale, None, None))
        if allow_injection and self.payload_families:
            for payload in self._select_payloads(rng, "sqli", 3):
                generated.append(
                    (
                        INJECTION,
                        payload.value,
                        f"sqli-{payload.label}",
                        payload.description or "SQL injection probe",
                        "sqli",
                        payload.label,
                    )
                )
            for payload in self._select_payloads(rng, "ssti", 2):
                generated.append(
                    (
                        INJECTION,
                        payload.value,
                        f"ssti-{payload.label}",
                        "Template expression probe",
                        "ssti",
                        payload.label,
                    )
                )
        if allow_nosqli and "nosqli" in self.payload_families:
            for payload in self._select_payloads(rng, "nosqli", 2):
                generated.append(
                    (
                        INJECTION,
                        payload.value,
                        f"nosqli-{payload.label}",
                        "NoSQL operator probe",
                        "nosqli",
                        payload.label,
                    )
                )
        for mutator, value, rationale in self._type_confusions(schema):
            generated.append((TYPE_CONFUSION, value, mutator, rationale, None, None))
        generated = generated[: self.max_per_field]
        mutations: list[Mutation] = []
        for index, (category, value, mutator, rationale, family, label) in enumerate(generated, 1):
            expected_marker = None
            if label is not None:
                expected_marker = self._marker_for(family, label)
            mutations.append(
                Mutation(
                    mutation_id=f"{operation.node_id}|{location}|{field}|{index:02d}",
                    operation_id=operation.node_id,
                    method=operation.method,
                    path=operation.path,
                    location=location,
                    field=field,
                    original=original,
                    mutated=value,
                    category=category,
                    mutator=mutator,
                    rationale=rationale,
                    pointer=pointer,
                    family=family,
                    payload_label=label,
                    expected_marker=expected_marker,
                )
            )
        return mutations

    def _marker_for(self, family: str | None, label: str) -> str | None:
        if family is None:
            return None
        for payload in PAYLOAD_FAMILIES.get(family, ()):
            if payload.label == label:
                return payload.marker
        return None

    def _select_payloads(self, rng: random.Random, family: str, count: int) -> list[Payload]:
        """Select payloads deterministically while always covering key shapes.

        Every SQL injection sample includes one tautology and one parse-error
        payload, every template injection sample includes a marker payload, and
        NoSQL injection starts from an operator object. The remaining slots are
        drawn with the per-field generator, which is what makes different seeds
        produce different (but reproducible) probe sets.
        """

        if family not in self.payload_families:
            return []
        pool = list(PAYLOAD_FAMILIES[family])
        if not pool:
            return []
        preferred: list[Payload] = []
        if family == "sqli":
            preferred = [payload for payload in pool if payload.kind == "tautology"][:1]
            preferred += [payload for payload in pool if payload.kind == "error"][:1]
        elif family == "ssti":
            preferred = [payload for payload in pool if payload.marker == "49"][:1]
            preferred += [payload for payload in pool if payload.marker == "7777777"][:1]
        elif family == "nosqli":
            preferred = pool[:1]
        remaining = [payload for payload in pool if payload not in preferred]
        rng.shuffle(remaining)
        return (preferred + remaining)[: min(count, len(pool))]

    def _boundary_values(self, schema: dict[str, Any]) -> list[tuple[str, Any, str]]:
        kind = schema_type(schema)
        normalized = normalize_schema(schema)
        values: list[tuple[str, Any, str]] = []
        if kind == "integer":
            values.extend(
                [
                    ("int32-min", INT32_MIN, "Signed 32-bit lower bound"),
                    ("int32-max", INT32_MAX, "Signed 32-bit upper bound"),
                    ("int64-min", INT64_MIN, "Signed 64-bit lower bound"),
                    ("int64-max", INT64_MAX, "Signed 64-bit upper bound"),
                    ("zero", 0, "Zero identifier boundary"),
                    ("negative", -1, "Negative identifier boundary"),
                ]
            )
            minimum = normalized.get("minimum")
            if isinstance(minimum, (int, float)) and float(minimum).is_integer():
                values.append(("below-minimum", int(minimum) - 1, "Value below the declared minimum"))
            maximum = normalized.get("maximum")
            if isinstance(maximum, (int, float)) and float(maximum).is_integer():
                values.append(("above-maximum", int(maximum) + 1, "Value above the declared maximum"))
        elif kind == "number":
            values.extend(
                [
                    ("zero", 0, "Numeric zero boundary"),
                    ("negative", -1, "Negative numeric boundary"),
                    ("huge", 1e308, "Very large finite number"),
                    ("tiny", 1e-308, "Very small finite number"),
                ]
            )
        elif kind == "string":
            max_length = normalized.get("maxLength")
            long_length = LONG_STRING_LENGTH
            if isinstance(max_length, int) and max_length + 1 < long_length:
                long_length = max_length + 1
            values.extend(
                [
                    ("empty", "", "Empty string"),
                    ("long", "a" * long_length, "String at the length boundary"),
                    ("null-byte", "probe\x00value", "Embedded null byte"),
                    ("whitespace", "   ", "Whitespace-only string"),
                ]
            )
            fmt = schema_format(normalized)
            invalid_by_format = {
                "email": "not-an-email",
                "uuid": "not-a-uuid",
                "date": "2024-13-45",
                "date-time": "not-a-timestamp",
                "uri": "not a uri",
                "url": "not a url",
            }
            if fmt in invalid_by_format:
                values.append(("invalid-format", invalid_by_format[fmt], f"Invalid {fmt} value"))
            enums = enum_values(normalized)
            if enums:
                values.append(("out-of-enum", "not-in-enum", "Value outside the enum"))
        elif kind == "boolean":
            values.append(("false", False, "Boolean false boundary"))
        elif kind == "array":
            values.append(("empty-array", [], "Empty array"))
        return values

    def _type_confusions(self, schema: dict[str, Any]) -> list[tuple[str, Any, str]]:
        kind = schema_type(schema)
        if kind == "integer" or kind == "number":
            return [
                ("string-for-number", "not-a-number", "String where a number is required"),
                ("object-for-number", {"value": 1}, "Object where a number is required"),
            ]
        if kind == "string":
            return [
                ("number-for-string", 12345, "Number where a string is required"),
                ("object-for-string", {"nested": "value"}, "Object where a string is required"),
            ]
        if kind == "boolean":
            return [
                ("string-for-boolean", "true", "String where a boolean is required"),
                ("number-for-boolean", 1, "Number where a boolean is required"),
            ]
        if kind == "array":
            return [
                ("string-for-array", "not-an-array", "String where an array is required"),
                ("object-for-array", {"0": "item"}, "Object where an array is required"),
            ]
        if kind == "object":
            return [
                ("string-for-object", "not-an-object", "String where an object is required"),
                ("array-for-object", [], "Array where an object is required"),
            ]
        return []

    def _mass_assignment_mutations(
        self, operation: Operation, request_schema: dict[str, Any]
    ) -> list[Mutation]:
        declared = set(normalize_schema(request_schema).get("properties") or {})
        mutations: list[Mutation] = []
        for index, (field, value) in enumerate(self.extra_fields, 1):
            if field in declared:
                continue
            mutations.append(
                Mutation(
                    mutation_id=f"{operation.node_id}|body|extra|{index:02d}",
                    operation_id=operation.node_id,
                    method=operation.method,
                    path=operation.path,
                    location="body",
                    field=field,
                    original=None,
                    mutated=value,
                    category=MASS_ASSIGNMENT,
                    mutator="extra-field",
                    rationale=f"Undocumented {field!r} field added to the request body",
                    pointer=None,
                )
            )
            if len(mutations) >= 4:
                break
        return mutations


def mutations_to_dict(mutations: Iterable[Mutation]) -> list[dict[str, Any]]:
    return [mutation.to_dict() for mutation in mutations]


__all__ = [
    "BOUNDARY",
    "CATEGORIES",
    "INJECTION",
    "MASS_ASSIGNMENT",
    "Mutation",
    "MutationEngine",
    "TYPE_CONFUSION",
    "mutations_to_dict",
]
