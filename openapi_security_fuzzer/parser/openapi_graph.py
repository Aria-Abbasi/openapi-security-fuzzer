"""Producer-consumer dependency graph over an OpenAPI operation set.

The graph answers one question: which operation creates a resource identifier
that another operation needs in its path? That ordering is what turns a list of
endpoints into a stateful security flow.
"""

from __future__ import annotations

import heapq
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ..errors import SpecLoadError
from .loader import document_title, document_version, load_document
from .refs import RefResolver
from .schema import (
    IdentifierField,
    identifier_candidates,
    normalize_schema,
    pointer_get,
    schema_title,
    schema_type,
)

HTTP_METHODS = ("get", "post", "put", "patch", "delete")
METHOD_RANK = {"post": 0, "get": 1, "put": 2, "patch": 3, "delete": 4}
EDGE_THRESHOLD = 0.55
_PLACEHOLDER = re.compile(r"^\{([^}]+)\}$")
_SINGULAR_RULES = (
    ("ies", "y"),
    ("ses", "s"),
    ("s", ""),
)


def singular(value: str) -> str:
    lowered = value.lower()
    for suffix, replacement in _SINGULAR_RULES:
        if lowered.endswith(suffix) and len(lowered) > len(suffix) + 1:
            return lowered[: -len(suffix)] + replacement
    return lowered


def _static_segments(path: str) -> list[str]:
    return [segment for segment in path.strip("/").split("/") if segment and not _PLACEHOLDER.match(segment)]


def _resource_for_path(path: str) -> str:
    segments = _static_segments(path)
    return segments[-1] if segments else ""


def _resource_for_parameter(path: str, parameter: str) -> str:
    raw_segments = [segment for segment in path.strip("/").split("/") if segment]
    for index, segment in enumerate(raw_segments):
        match = _PLACEHOLDER.match(segment)
        if match and match.group(1) == parameter:
            for previous in reversed(raw_segments[:index]):
                if not _PLACEHOLDER.match(previous):
                    return previous
    return ""


@dataclass(frozen=True)
class Parameter:
    name: str
    location: str
    required: bool
    schema: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "in": self.location,
            "required": self.required,
            "type": schema_type(self.schema),
        }


@dataclass(frozen=True)
class IdentifierSpec:
    """How to harvest an identifier from a producer response."""

    status_code: str
    pointer: str
    field: str
    type: str
    schema_title: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status_code,
            "pointer": self.pointer,
            "field": self.field,
            "type": self.type,
            "schema_title": self.schema_title,
        }


@dataclass
class Operation:
    node_id: str
    method: str
    path: str
    operation_id: str
    summary: str
    tags: tuple[str, ...]
    parameters: tuple[Parameter, ...]
    request_schema: dict[str, Any]
    responses: dict[str, dict[str, Any]]
    security: tuple[dict[str, Any], ...]
    deprecated: bool
    identifiers: tuple[IdentifierSpec, ...] = field(default_factory=tuple)

    @property
    def path_parameters(self) -> tuple[Parameter, ...]:
        return tuple(parameter for parameter in self.parameters if parameter.location == "path")

    @property
    def query_parameters(self) -> tuple[Parameter, ...]:
        return tuple(parameter for parameter in self.parameters if parameter.location == "query")

    @property
    def auth_required(self) -> bool:
        return any(bool(requirement) for requirement in self.security)

    @property
    def is_producer(self) -> bool:
        return bool(self.identifiers)

    def extract_identifier(self, body: Any) -> tuple[IdentifierSpec, Any] | None:
        for spec in self.identifiers:
            value = pointer_get(body, spec.pointer)
            if isinstance(value, bool) or value is None:
                continue
            if isinstance(value, (str, int, float)):
                return spec, value
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "method": self.method,
            "path": self.path,
            "operation_id": self.operation_id,
            "summary": self.summary,
            "tags": list(self.tags),
            "auth_required": self.auth_required,
            "deprecated": self.deprecated,
            "parameters": [parameter.to_dict() for parameter in self.parameters],
            "request_schema": self.request_schema,
            "responses": self.responses,
            "identifiers": [item.to_dict() for item in self.identifiers],
            "is_producer": self.is_producer,
        }


@dataclass(frozen=True)
class Edge:
    """A producer operation feeding an identifier into a consumer path."""

    source: str
    target: str
    parameter: str
    pointer: str
    value_type: str
    confidence: float
    signals: tuple[str, ...]

    @property
    def consumer_parameter(self) -> str:
        return self.parameter

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "parameter": self.parameter,
            "pointer": self.pointer,
            "value_type": self.value_type,
            "confidence": self.confidence,
            "signals": list(self.signals),
        }


@dataclass
class OpenAPIGraph:
    title: str
    version: str
    openapi_version: str
    operations: dict[str, Operation]
    edges: list[Edge]
    execution_order: list[str]
    cycles: list[str]
    circular_refs: list[str]
    resolver_errors: list[str]
    base_url: str | None = None

    def operation(self, node_id: str) -> Operation:
        return self.operations[node_id]

    def outgoing(self, node_id: str) -> list[Edge]:
        return [edge for edge in self.edges if edge.source == node_id]

    def incoming(self, node_id: str) -> list[Edge]:
        return [edge for edge in self.edges if edge.target == node_id]

    def consumers_of(self, node_id: str) -> list[Operation]:
        return [self.operations[edge.target] for edge in self.outgoing(node_id)]

    def producers_of(self, node_id: str) -> list[Operation]:
        return [self.operations[edge.source] for edge in self.incoming(node_id)]

    def edge_for(self, target: str, parameter: str) -> Edge | None:
        for edge in self.edges:
            if edge.target == target and edge.parameter == parameter:
                return edge
        return None

    @property
    def ordered_operations(self) -> list[Operation]:
        return [self.operations[node_id] for node_id in self.execution_order]

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "version": self.version,
            "openapi_version": self.openapi_version,
            "base_url": self.base_url,
            "operations": [self.operations[node_id].to_dict() for node_id in sorted(self.operations)],
            "edges": [edge.to_dict() for edge in self.edges],
            "execution_order": list(self.execution_order),
            "cycles": list(self.cycles),
            "circular_refs": list(self.circular_refs),
            "resolver_errors": list(self.resolver_errors),
            "stats": {
                "operations": len(self.operations),
                "edges": len(self.edges),
                "producers": len({edge.source for edge in self.edges}),
                "consumers": len({edge.target for edge in self.edges}),
            },
        }


def _security_requirements(
    operation: dict[str, Any], document_security: Any
) -> tuple[dict[str, Any], ...]:
    raw = operation.get("security", document_security)
    if not isinstance(raw, list):
        return ()
    return tuple(item for item in raw if isinstance(item, dict))


def _parse_parameters(raw: Any) -> dict[tuple[str, str], Parameter]:
    parsed: dict[tuple[str, str], Parameter] = {}
    if not isinstance(raw, list):
        return parsed
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        location = item.get("in")
        if not isinstance(name, str) or location not in ("path", "query", "header", "cookie"):
            continue
        schema = item.get("schema")
        if not isinstance(schema, dict):
            schema = {}
        parsed[(name, location)] = Parameter(
            name=name,
            location=location,
            required=bool(item.get("required")) or location == "path",
            schema=normalize_schema(schema),
        )
    return parsed


def _request_schema(operation: dict[str, Any]) -> dict[str, Any]:
    body = operation.get("requestBody")
    if not isinstance(body, dict):
        return {}
    content = body.get("content")
    if not isinstance(content, dict):
        return {}
    for media_type in ("application/json", "application/*+json"):
        media = content.get(media_type)
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            return media["schema"]
    for media in content.values():
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            return media["schema"]
    return {}


def _response_schemas(operation: dict[str, Any]) -> dict[str, dict[str, Any]]:
    responses = operation.get("responses")
    if not isinstance(responses, dict):
        return {}
    schemas: dict[str, dict[str, Any]] = {}
    for status, response in responses.items():
        if not isinstance(response, dict):
            continue
        content = response.get("content")
        if not isinstance(content, dict):
            continue
        for media in content.values():
            if isinstance(media, dict) and isinstance(media.get("schema"), dict):
                schemas[str(status)] = media["schema"]
                break
    return schemas


def _identifier_specs(operation: dict[str, Any]) -> tuple[IdentifierSpec, ...]:
    response_schemas = _response_schemas(operation)
    ordered_statuses = sorted(
        response_schemas,
        key=lambda status: (
            0 if status.startswith("201") else 1 if status.startswith("200") else 2,
            status,
        ),
    )
    specs: list[IdentifierSpec] = []
    for status in ordered_statuses:
        if not status.startswith("2"):
            continue
        schema = response_schemas[status]
        candidates = identifier_candidates(schema)
        if not candidates:
            continue
        title = schema_title(schema)
        for candidate in candidates:
            specs.append(_spec_from_candidate(status, candidate, title))
        if specs:
            break
    return tuple(specs)


def _spec_from_candidate(
    status: str, candidate: IdentifierField, title: str | None
) -> IdentifierSpec:
    return IdentifierSpec(
        status_code=status,
        pointer=candidate.pointer,
        field=candidate.name,
        type=candidate.type,
        schema_title=title,
    )


def _score_edge(
    producer: Operation, consumer: Operation, parameter: Parameter
) -> tuple[float, tuple[str, ...]]:
    producer_resource = _resource_for_path(producer.path)
    consumer_resource = _resource_for_parameter(consumer.path, parameter.name)
    producer_singular = singular(producer_resource)
    consumer_singular = singular(consumer_resource)
    signals: list[str] = []
    score = 0.0
    if producer_resource and producer_resource == consumer_resource:
        score += 0.45
        signals.append("same-collection")
    elif producer_singular and producer_singular == consumer_singular:
        score += 0.45
        signals.append("same-collection-singular")
    identifier = producer.identifiers[0] if producer.identifiers else None
    title = identifier.schema_title if identifier else None
    if title:
        title_singular = singular(re.sub(r"[^A-Za-z0-9]", "", title))
        if title_singular in (producer_singular, consumer_singular):
            score += 0.25
            signals.append("schema-title-match")
    parameter_lower = parameter.name.lower()
    generic_parameter = parameter_lower in ("id", "uuid", "key")
    named_parameter = parameter_lower in (
        f"{consumer_singular}_id",
        f"{consumer_singular}id",
        f"{producer_singular}_id",
        f"{producer_singular}id",
    )
    if generic_parameter or named_parameter:
        score += 0.2
        signals.append("parameter-name-match")
    if set(producer.tags) & set(consumer.tags):
        score += 0.1
        signals.append("shared-tag")
    return round(min(score, 1.0), 3), tuple(signals)


def _execution_order(operations: dict[str, Operation], edges: list[Edge]) -> tuple[list[str], list[str]]:
    indegree = {node_id: 0 for node_id in operations}
    outgoing: dict[str, list[str]] = {node_id: [] for node_id in operations}
    for edge in edges:
        if edge.source == edge.target:
            continue
        outgoing[edge.source].append(edge.target)
        indegree[edge.target] += 1

    def key(node_id: str) -> tuple[int, int, str]:
        operation = operations[node_id]
        return (len(operation.path_parameters), METHOD_RANK.get(operation.method, 9), operation.path)

    ready: list[tuple[tuple[int, int, str], str]] = [
        (key(node_id), node_id) for node_id, degree in indegree.items() if degree == 0
    ]
    heapq.heapify(ready)
    order: list[str] = []
    while ready:
        _, node_id = heapq.heappop(ready)
        order.append(node_id)
        for target in sorted(outgoing[node_id]):
            indegree[target] -= 1
            if indegree[target] == 0:
                heapq.heappush(ready, (key(target), target))
    placed = set(order)
    remaining = sorted((node_id for node_id in operations if node_id not in placed), key=key)
    order.extend(remaining)
    return order, remaining


def build_graph(
    source: dict[str, Any] | str,
    *,
    strict_refs: bool = False,
    base_url: str | None = None,
) -> OpenAPIGraph:
    """Parse a document and build the producer-consumer execution graph."""

    document = load_document(source)
    resolver = RefResolver(document, strict=strict_refs)
    resolved = resolver.resolve()
    paths = resolved.get("paths")
    if not isinstance(paths, dict):
        raise SpecLoadError("OpenAPI document has no paths object")
    document_security = resolved.get("security")

    operations: dict[str, Operation] = {}
    duplicate_operation_ids: dict[str, int] = {}
    for path in sorted(paths):
        path_item = paths[path]
        if not isinstance(path_item, dict):
            continue
        path_level = _parse_parameters(path_item.get("parameters"))
        for method in HTTP_METHODS:
            raw_operation = path_item.get(method)
            if not isinstance(raw_operation, dict):
                continue
            merged = dict(path_level)
            merged.update(_parse_parameters(raw_operation.get("parameters")))
            declared_names = {name for name, location in merged if location == "path"}
            for parameter_name in re.findall(r"\{([^}]+)\}", str(path)):
                if parameter_name not in declared_names:
                    merged[(parameter_name, "path")] = Parameter(
                        name=parameter_name,
                        location="path",
                        required=True,
                        schema={"type": "string"},
                    )
            parameters = tuple(
                merged[key]
                for key in sorted(merged, key=lambda item: (item[1] != "path", item[0]))
            )
            operation_id = str(raw_operation.get("operationId") or "").strip()
            if not operation_id:
                cleaned = str(path).strip("/").replace("/", "_").replace("{", "").replace("}", "")
                operation_id = f"{method}_{cleaned or 'root'}"
            if operation_id in duplicate_operation_ids:
                duplicate_operation_ids[operation_id] += 1
                operation_id = f"{operation_id}_{duplicate_operation_ids[operation_id]}"
            else:
                duplicate_operation_ids[operation_id] = 1
            node_id = f"{method.upper()} {path}"
            summary = str(raw_operation.get("summary") or raw_operation.get("description") or "")
            tags = raw_operation.get("tags")
            operation = Operation(
                node_id=node_id,
                method=method.upper(),
                path=str(path),
                operation_id=operation_id,
                summary=summary,
                tags=tuple(str(tag) for tag in tags) if isinstance(tags, list) else (),
                parameters=parameters,
                request_schema=_request_schema(raw_operation),
                responses=_response_schemas(raw_operation),
                security=_security_requirements(raw_operation, document_security),
                deprecated=bool(raw_operation.get("deprecated")),
                identifiers=_identifier_specs(raw_operation),
            )
            operations[node_id] = operation

    edges: list[Edge] = []
    producers = [op for op in operations.values() if op.is_producer and op.method in ("POST", "PUT")]
    for consumer in sorted(operations.values(), key=lambda item: item.node_id):
        for parameter in consumer.path_parameters:
            candidates: list[tuple[float, tuple[str, ...], Operation]] = []
            for producer in producers:
                if producer.node_id == consumer.node_id:
                    continue
                score, signals = _score_edge(producer, consumer, parameter)
                if score >= EDGE_THRESHOLD:
                    candidates.append((score, signals, producer))
            if not candidates:
                continue
            candidates.sort(key=lambda item: (-item[0], item[2].node_id))
            score, signals, producer = candidates[0]
            identifier = producer.identifiers[0]
            edges.append(
                Edge(
                    source=producer.node_id,
                    target=consumer.node_id,
                    parameter=parameter.name,
                    pointer=identifier.pointer,
                    value_type=identifier.type,
                    confidence=score,
                    signals=signals,
                )
            )

    edges.sort(key=lambda edge: (edge.target, edge.parameter, edge.source))
    order, cycles = _execution_order(operations, edges)
    return OpenAPIGraph(
        title=document_title(resolved),
        version=document_version(resolved),
        openapi_version=str(resolved.get("openapi", "")),
        operations=operations,
        edges=edges,
        execution_order=order,
        cycles=cycles,
        circular_refs=list(resolver.circular_refs),
        resolver_errors=list(resolver.errors),
        base_url=base_url,
    )


def iter_producers(graph: OpenAPIGraph) -> Iterable[Operation]:
    seen: set[str] = set()
    for edge in graph.edges:
        if edge.source in seen:
            continue
        seen.add(edge.source)
        yield graph.operations[edge.source]
