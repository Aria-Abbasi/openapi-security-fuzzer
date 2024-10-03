"""Request planning: turn graph operations into concrete HTTP requests."""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..http import HttpExchange, HttpExecutor, Identity
from ..mutators.engine import MASS_ASSIGNMENT, Mutation
from ..parser.openapi_graph import Operation, Parameter
from ..parser.schema import (
    example_value,
    normalize_schema,
    pointer_set,
    schema_type,
)

_PLACEHOLDER = re.compile(r"\{([^}]+)\}")


def _encode_query_value(value: Any) -> Any:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return value


def build_path(operation: Operation, values: dict[str, Any] | None = None) -> str:
    values = values or {}
    path = operation.path

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in values:
            return str(values[name])
        for parameter in operation.path_parameters:
            if parameter.name == name:
                return str(example_value(parameter.schema, name=name))
        return str(example_value({}, name=name))

    return _PLACEHOLDER.sub(replace, path)


def build_query(operation: Operation) -> dict[str, Any]:
    query: dict[str, Any] = {}
    for parameter in operation.query_parameters:
        value = example_value(parameter.schema, name=parameter.name)
        query[parameter.name] = _encode_query_value(value)
    return query


def build_body(schema: Any) -> Any:
    normalized = normalize_schema(schema)
    kind = schema_type(normalized)
    if kind != "object":
        return example_value(normalized)
    properties = normalized.get("properties")
    if not isinstance(properties, dict):
        return {}
    return {
        name: example_value(child, name=str(name))
        for name, child in properties.items()
    }


@dataclass
class RequestPlan:
    """A mutable request template for one operation."""

    operation: Operation
    path: str
    query: dict[str, Any] = field(default_factory=dict)
    body: Any = None
    has_body: bool = False
    path_values: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def for_operation(
        cls, operation: Operation, *, path_values: dict[str, Any] | None = None
    ) -> RequestPlan:
        values = dict(path_values or {})
        request_schema = normalize_schema(operation.request_schema)
        has_body = bool(request_schema) and operation.method in ("POST", "PUT", "PATCH")
        body = build_body(request_schema) if has_body else None
        return cls(
            operation=operation,
            path=build_path(operation, values),
            query=build_query(operation),
            body=body,
            has_body=has_body,
            path_values=values,
        )

    def clone(self) -> RequestPlan:
        return RequestPlan(
            operation=self.operation,
            path=self.path,
            query=dict(self.query),
            body=copy.deepcopy(self.body),
            has_body=self.has_body,
            path_values=dict(self.path_values),
        )

    def with_query(self, name: str, value: Any) -> RequestPlan:
        plan = self.clone()
        plan.query[name] = _encode_query_value(value)
        return plan

    def with_path_value(self, name: str, value: Any) -> RequestPlan:
        plan = self.clone()
        plan.path_values[name] = value
        plan.path = build_path(plan.operation, plan.path_values)
        return plan

    def with_body_pointer(self, pointer: str, value: Any) -> RequestPlan:
        plan = self.clone()
        plan.body = pointer_set(plan.body, pointer, value)
        return plan

    def with_extra_field(self, name: str, value: Any) -> RequestPlan:
        plan = self.clone()
        if not isinstance(plan.body, dict):
            plan.body = {}
        plan.body[name] = copy.deepcopy(value)
        plan.has_body = True
        return plan

    def apply(self, mutation: Mutation) -> RequestPlan:
        if mutation.location == "query":
            return self.with_query(mutation.field, mutation.mutated)
        if mutation.location == "path":
            return self.with_path_value(mutation.field, mutation.mutated)
        if mutation.location == "body":
            if mutation.category == MASS_ASSIGNMENT:
                return self.with_extra_field(mutation.field, mutation.mutated)
            if mutation.pointer:
                return self.with_body_pointer(mutation.pointer, mutation.mutated)
        return self.clone()

    async def execute(self, executor: HttpExecutor, identity: Identity | None) -> HttpExchange:
        params = {key: value for key, value in self.query.items() if value is not None}
        if self.has_body:
            return await executor.send(
                self.operation.method,
                self.path,
                identity=identity,
                params=params or None,
                json_body=self.body,
            )
        return await executor.send(
            self.operation.method,
            self.path,
            identity=identity,
            params=params or None,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation.node_id,
            "path": self.path,
            "query": self.query,
            "body": self.body,
            "has_body": self.has_body,
        }


def parameter_example(parameter: Parameter) -> Any:
    return example_value(parameter.schema, name=parameter.name)
