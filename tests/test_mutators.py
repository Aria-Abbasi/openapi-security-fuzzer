"""Mutation engine behavior: typed boundaries, determinism, injection probes."""

from __future__ import annotations

from typing import Any

import pytest

from openapi_security_fuzzer.mutators.engine import (
    BOUNDARY,
    MASS_ASSIGNMENT,
    TYPE_CONFUSION,
    Mutation,
    MutationEngine,
)
from openapi_security_fuzzer.mutators.payloads import INT32_MAX, INT32_MIN, INT64_MAX, INT64_MIN
from openapi_security_fuzzer.parser.openapi_graph import Operation, Parameter


def make_operation(
    *,
    node_id: str = "POST /items",
    method: str = "POST",
    path: str = "/items",
    request_schema: dict[str, Any] | None = None,
    parameters: tuple[Parameter, ...] = (),
) -> Operation:
    return Operation(
        node_id=node_id,
        method=method,
        path=path,
        operation_id=node_id.lower().replace(" ", "_"),
        summary="",
        tags=("items",),
        parameters=parameters,
        request_schema=request_schema or {},
        responses={},
        security=(),
        deprecated=False,
    )


def item_operation() -> Operation:
    return make_operation(
        request_schema={
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {"type": "string", "maxLength": 120},
                "price": {"type": "integer"},
                "description": {"type": "string"},
                "active": {"type": "boolean"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "metadata": {
                    "type": "object",
                    "properties": {"source": {"type": "string"}},
                },
            },
        }
    )


def search_operation() -> Operation:
    return make_operation(
        node_id="GET /search",
        method="GET",
        path="/search",
        parameters=(Parameter("q", "query", True, {"type": "string"}),),
    )


def test_same_seed_is_byte_for_byte_deterministic() -> None:
    first = MutationEngine(seed=77).mutations_for_operation(item_operation())
    second = MutationEngine(seed=77).mutations_for_operation(item_operation())
    assert [mutation.to_dict() for mutation in first] == [mutation.to_dict() for mutation in second]
    assert [mutation.mutation_id for mutation in first] == [mutation.mutation_id for mutation in second]


def test_different_seed_changes_injection_selection() -> None:
    first = MutationEngine(seed=11).mutations_for_operation(search_operation())
    second = MutationEngine(seed=12).mutations_for_operation(search_operation())
    first_payloads = {(mutation.field, mutation.payload_label) for mutation in first if mutation.family}
    second_payloads = {(mutation.field, mutation.payload_label) for mutation in second if mutation.family}
    assert first_payloads != second_payloads


def test_integer_boundaries_are_typed_and_cover_32_and_64_bit_limits() -> None:
    mutations = MutationEngine(seed=5).mutations_for_operation(item_operation())
    price_boundaries = [
        mutation
        for mutation in mutations
        if mutation.field == "price" and mutation.category == BOUNDARY
    ]
    values = {mutation.mutated for mutation in price_boundaries}
    assert {INT32_MIN, INT32_MAX, INT64_MIN, INT64_MAX, 0, -1} <= values
    assert all(isinstance(value, int) and not isinstance(value, bool) for value in values)


def test_string_boundaries_are_strings_and_include_nul_and_long_values() -> None:
    mutations = MutationEngine(seed=5).mutations_for_operation(item_operation())
    name_boundaries = [
        mutation
        for mutation in mutations
        if mutation.field == "name" and mutation.category == BOUNDARY
    ]
    values = [mutation.mutated for mutation in name_boundaries]
    assert "" in values
    assert "\x00" in "".join(values)
    assert any(isinstance(value, str) and len(value) > 100 for value in values)
    assert all(isinstance(value, str) for value in values)


def test_boolean_boundary_remains_boolean() -> None:
    mutations = MutationEngine(seed=5).mutations_for_operation(item_operation())
    boolean_boundaries = [
        mutation
        for mutation in mutations
        if mutation.field == "active" and mutation.category == BOUNDARY
    ]
    assert boolean_boundaries
    assert all(isinstance(mutation.mutated, bool) for mutation in boolean_boundaries)


def test_type_confusion_deliberately_changes_types() -> None:
    mutations = MutationEngine(seed=5).mutations_for_operation(item_operation())
    price_confusions = [
        mutation
        for mutation in mutations
        if mutation.field == "price" and mutation.category == TYPE_CONFUSION
    ]
    assert any(isinstance(mutation.mutated, str) for mutation in price_confusions)
    assert any(isinstance(mutation.mutated, dict) for mutation in price_confusions)
    string_confusions = [
        mutation
        for mutation in mutations
        if mutation.field == "description" and mutation.category == TYPE_CONFUSION
    ]
    assert any(isinstance(mutation.mutated, int) for mutation in string_confusions)


def test_injection_payloads_cover_sql_and_template_families() -> None:
    mutations = MutationEngine(seed=9).mutations_for_operation(
        make_operation(
            node_id="POST /preview",
            path="/preview",
            request_schema={
                "type": "object",
                "required": ["template"],
                "properties": {"template": {"type": "string"}},
            },
        )
    )
    families = {mutation.family for mutation in mutations if mutation.family}
    assert {"sqli", "ssti", "nosqli"} <= families
    template_probes = [mutation for mutation in mutations if mutation.family == "ssti"]
    assert any(mutation.mutated == "{{7*7}}" for mutation in template_probes)
    assert all(mutation.expected_marker for mutation in template_probes)
    assert any(mutation.mutated == "' OR '1'='1" for mutation in mutations if mutation.family == "sqli")


def test_array_and_object_fields_get_type_confusion_mutations() -> None:
    mutations = MutationEngine(seed=5).mutations_for_operation(item_operation())
    tag_confusions = [
        mutation
        for mutation in mutations
        if mutation.field == "tags" and mutation.category == TYPE_CONFUSION
    ]
    assert tag_confusions
    assert any(isinstance(mutation.mutated, str) for mutation in tag_confusions)
    assert any(isinstance(mutation.mutated, dict) for mutation in tag_confusions)
    metadata_confusions = [
        mutation
        for mutation in mutations
        if mutation.field == "metadata" and mutation.category == TYPE_CONFUSION
    ]
    assert metadata_confusions
    assert any(isinstance(mutation.mutated, str) for mutation in metadata_confusions)
    assert any(isinstance(mutation.mutated, list) for mutation in metadata_confusions)
    tag_boundaries = [
        mutation
        for mutation in mutations
        if mutation.field == "tags" and mutation.category == BOUNDARY
    ]
    assert any(mutation.mutated == [] for mutation in tag_boundaries)


def test_mass_assignment_adds_undocumented_fields() -> None:
    mutations = MutationEngine(seed=3).mutations_for_operation(item_operation())
    extras = [mutation for mutation in mutations if mutation.category == MASS_ASSIGNMENT]
    assert extras
    assert len(extras) <= 4
    assert {"is_admin", "role"} <= {mutation.field for mutation in extras}
    assert all(mutation.location == "body" for mutation in extras)


def test_enum_boundary_uses_out_of_enum_value() -> None:
    operation = make_operation(
        node_id="GET /filter",
        method="GET",
        path="/filter",
        parameters=(
            Parameter("status", "query", False, {"type": "string", "enum": ["open", "closed"]}),
        ),
    )
    mutations = MutationEngine(seed=1).mutations_for_operation(operation)
    values = [mutation.mutated for mutation in mutations if mutation.category == BOUNDARY]
    assert "not-in-enum" in values


def test_path_parameter_boundaries_are_generated() -> None:
    operation = make_operation(
        node_id="GET /items/{item_id}",
        method="GET",
        path="/items/{item_id}",
        parameters=(Parameter("item_id", "path", True, {"type": "integer"}),),
    )
    mutations = MutationEngine(seed=1).mutations_for_operation(operation)
    path_mutations = [mutation for mutation in mutations if mutation.location == "path"]
    assert path_mutations
    assert all(mutation.category == BOUNDARY for mutation in path_mutations)
    assert all(isinstance(mutation.mutated, int) for mutation in path_mutations)


def test_per_field_cap_is_enforced() -> None:
    engine = MutationEngine(seed=2, max_per_field=3)
    mutations = engine.mutations_for_operation(item_operation())
    by_field: dict[str, int] = {}
    for mutation in mutations:
        by_field[mutation.field] = by_field.get(mutation.field, 0) + 1
    assert by_field
    assert all(count <= 3 for count in by_field.values())


def test_replay_metadata_is_present_on_each_mutation() -> None:
    mutations = MutationEngine(seed=2).mutations_for_operation(item_operation())
    assert mutations
    for mutation in mutations:
        assert isinstance(mutation, Mutation)
        assert mutation.operation_id == "POST /items"
        assert mutation.method == "POST"
        assert mutation.path == "/items"
        assert mutation.mutator
        assert mutation.rationale
        assert mutation.mutation_id.startswith("POST /items|")


def test_mutations_for_graph_are_bounded(sample_graph) -> None:
    engine = MutationEngine(seed=6, max_per_field=2, max_total=7)
    mutations = engine.mutations_for_graph(sample_graph)
    assert 0 < len(mutations) <= 7
    assert all(mutation.operation_id in sample_graph.operations for mutation in mutations)


def test_unknown_payload_family_is_rejected() -> None:
    with pytest.raises(ValueError):
        MutationEngine(payload_families=("sqli", "made-up"))
    with pytest.raises(ValueError):
        MutationEngine(max_per_field=0)
