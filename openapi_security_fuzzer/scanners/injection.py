"""Injection and mass-assignment probing.

Injection findings require evidence beyond a changed status code: a result set
that grows under a tautology payload, a server error caused by SQL
metacharacters, a template marker that only appears after evaluation, or an
undocumented field that changes the response body.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..errors import RequestBudgetExceeded, TransportFailure
from ..findings import Finding, make_finding
from ..http import ANONYMOUS, HttpExchange, HttpExecutor, Identity
from ..logging_setup import get_logger
from ..mutators.engine import INJECTION, MASS_ASSIGNMENT, Mutation, MutationEngine
from ..parser.openapi_graph import Operation
from .requests import RequestPlan

logger = get_logger("scanners.injection")
_SQL_ERROR_SIGNATURES = (
    "sqlite3.",
    "operationalerror",
    "sql syntax",
    "you have an error in your sql",
    "syntax error at or near",
    "unrecognized token",
    "unterminated quoted string",
    "sequelize",
)
_NOSQL_ERROR_SIGNATURES = (
    "mongoerror",
    "bsontypeerror",
    "casterror",
    "unknown operator",
)
_MAX_EVIDENCE = 3


@dataclass
class InjectionResult:
    findings: list[Finding] = field(default_factory=list)
    probed: set[str] = field(default_factory=set)
    request_counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    probes: int = 0
    truncated: bool = False


def json_record_count(value: Any) -> int:
    """Largest list length anywhere in a decoded JSON document."""

    if isinstance(value, list):
        inner = max((json_record_count(item) for item in value), default=0)
        return max(len(value), inner)
    if isinstance(value, dict):
        return max((json_record_count(child) for child in value.values()), default=0)
    return 0


def _contains_signature(text: str, signatures: tuple[str, ...]) -> bool:
    lowered = text.lower()
    return any(signature in lowered for signature in signatures)


def _find_field(value: Any, field: str) -> tuple[bool, Any]:
    if isinstance(value, dict):
        if field in value:
            return True, value[field]
        for child in value.values():
            found, result = _find_field(child, field)
            if found:
                return found, result
    elif isinstance(value, list):
        for item in value:
            found, result = _find_field(item, field)
            if found:
                return found, result
    return False, None


def _evidence(exchange: HttpExchange, label: str) -> dict[str, Any]:
    payload = exchange.to_dict()
    payload["label"] = label
    return payload


class InjectionScanner:
    def __init__(
        self,
        graph_operations: list[Operation],
        executor: HttpExecutor,
        engine: MutationEngine,
        identity: Identity | None = None,
        *,
        max_operations: int = 60,
    ) -> None:
        self.operations = list(graph_operations)[:max_operations]
        self.executor = executor
        self.engine = engine
        self.identity = identity or ANONYMOUS
        self._seen: set[str] = set()

    async def run(self) -> InjectionResult:
        result = InjectionResult()
        for operation in self.operations:
            try:
                mutations = [
                    mutation
                    for mutation in self.engine.mutations_for_operation(operation)
                    if mutation.category in (INJECTION, MASS_ASSIGNMENT)
                ]
            except ValueError as exc:
                result.errors.append(f"{operation.node_id}: {exc}")
                continue
            if not mutations:
                continue
            plan = RequestPlan.for_operation(operation)
            result.probed.add(operation.node_id)
            self._count(result, operation.node_id)
            try:
                baseline = await plan.execute(self.executor, self.identity)
            except TransportFailure as exc:
                result.errors.append(str(exc))
                continue
            baseline_json = baseline.response.json()
            for mutation in mutations:
                probe_plan = plan.apply(mutation)
                self._count(result, operation.node_id)
                try:
                    probe = await probe_plan.execute(self.executor, self.identity)
                except RequestBudgetExceeded as exc:
                    result.errors.append(str(exc))
                    result.truncated = True
                    result.findings.sort(key=lambda finding: finding.sort_key())
                    return result
                except TransportFailure as exc:
                    result.errors.append(str(exc))
                    continue
                result.probes += 1
                finding = self._classify(
                    operation, mutation, baseline, probe, baseline_json
                )
                if finding is not None:
                    self._add(result, finding)
        result.findings.sort(key=lambda finding: finding.sort_key())
        return result

    def _classify(
        self,
        operation: Operation,
        mutation: Mutation,
        baseline: HttpExchange,
        probe: HttpExchange,
        baseline_json: Any,
    ) -> Finding | None:
        probe_json = probe.response.json()
        base_text = baseline.response.text
        probe_text = probe.response.text
        if (
            mutation.category == INJECTION
            and mutation.family == "ssti"
            and mutation.expected_marker
            and baseline.response.status < 400
            and probe.response.status < 400
            and mutation.expected_marker in probe_text
            and mutation.expected_marker not in base_text
        ):
            return make_finding(
                "ssti-template",
                method=operation.method,
                path=operation.path,
                operation_id=operation.operation_id,
                identity=self.identity.name,
                parameter=mutation.field,
                location=mutation.location,
                description=(
                    f"Template expression {mutation.mutated!r} sent in {mutation.location} field "
                    f"{mutation.field!r} was evaluated: the marker {mutation.expected_marker!r} "
                    "appeared in the response."
                ),
                confidence="high" if mutation.expected_marker == "7777777" else "medium",
                evidence=[
                    _evidence(baseline, "baseline"),
                    _evidence(probe, f"probe:{mutation.mutator}"),
                ],
            )
        if mutation.category == INJECTION and mutation.family == "sqli":
            if baseline.response.status < 400 and probe.response.status >= 500:
                return make_finding(
                    "sqli-error",
                    method=operation.method,
                    path=operation.path,
                    operation_id=operation.operation_id,
                    identity=self.identity.name,
                    parameter=mutation.field,
                    location=mutation.location,
                    description=(
                        f"SQL metacharacter payload {mutation.mutated!r} sent in "
                        f"{mutation.location} field {mutation.field!r} produced HTTP "
                        f"{probe.response.status} after a {baseline.response.status} baseline."
                    ),
                    confidence="high",
                    evidence=[
                        _evidence(baseline, "baseline"),
                        _evidence(probe, f"probe:{mutation.mutator}"),
                    ],
                )
            if baseline.response.status < 400 and probe.response.status < 400:
                expansion = json_record_count(probe_json) - json_record_count(baseline_json)
                if expansion > 0:
                    return make_finding(
                        "sqli-boolean",
                        method=operation.method,
                        path=operation.path,
                        operation_id=operation.operation_id,
                        identity=self.identity.name,
                        parameter=mutation.field,
                        location=mutation.location,
                        description=(
                            f"Tautology payload {mutation.mutated!r} in {mutation.location} field "
                            f"{mutation.field!r} returned {json_record_count(probe_json)} records "
                            f"versus {json_record_count(baseline_json)} for the benign baseline."
                        ),
                        confidence="high",
                        evidence=[
                            _evidence(baseline, "baseline"),
                            _evidence(probe, f"probe:{mutation.mutator}"),
                        ],
                    )
            if not _contains_signature(base_text, _SQL_ERROR_SIGNATURES) and _contains_signature(
                probe_text, _SQL_ERROR_SIGNATURES
            ):
                return make_finding(
                    "sqli-error",
                    method=operation.method,
                    path=operation.path,
                    operation_id=operation.operation_id,
                    identity=self.identity.name,
                    parameter=mutation.field,
                    location=mutation.location,
                    description=(
                        f"Payload {mutation.mutated!r} produced a database error signature in the "
                        f"response for {operation.method} {operation.path}."
                    ),
                    confidence="medium",
                    evidence=[
                        _evidence(baseline, "baseline"),
                        _evidence(probe, f"probe:{mutation.mutator}"),
                    ],
                )
        if mutation.category == INJECTION and mutation.family == "nosqli":
            if baseline.response.status < 400 and probe.response.status >= 500:
                return make_finding(
                    "nosqli-operator",
                    method=operation.method,
                    path=operation.path,
                    operation_id=operation.operation_id,
                    identity=self.identity.name,
                    parameter=mutation.field,
                    location=mutation.location,
                    description=(
                        f"NoSQL operator payload {mutation.mutated!r} in {mutation.location} field "
                        f"{mutation.field!r} produced HTTP {probe.response.status}."
                    ),
                    confidence="medium",
                    evidence=[
                        _evidence(baseline, "baseline"),
                        _evidence(probe, f"probe:{mutation.mutator}"),
                    ],
                )
            if baseline.response.status < 400 and probe.response.status < 400:
                expansion = json_record_count(probe_json) - json_record_count(baseline_json)
                if expansion > 0:
                    return make_finding(
                        "nosqli-operator",
                        method=operation.method,
                        path=operation.path,
                        operation_id=operation.operation_id,
                        identity=self.identity.name,
                        parameter=mutation.field,
                        location=mutation.location,
                        description=(
                            f"Operator payload {mutation.mutated!r} in {mutation.location} field "
                            f"{mutation.field!r} returned {json_record_count(probe_json)} records "
                            f"versus {json_record_count(baseline_json)} for the scalar baseline."
                        ),
                        confidence="high",
                        evidence=[
                            _evidence(baseline, "baseline"),
                            _evidence(probe, f"probe:{mutation.mutator}"),
                        ],
                    )
        if mutation.category == MASS_ASSIGNMENT:
            if probe.response.status >= 400:
                return None
            probe_found, probe_value = _find_field(probe_json, mutation.field)
            if not probe_found:
                return None
            baseline_found, baseline_value = _find_field(baseline_json, mutation.field)
            if baseline_found and baseline_value == probe_value:
                return None
            return make_finding(
                "mass-assignment",
                method=operation.method,
                path=operation.path,
                operation_id=operation.operation_id,
                identity=self.identity.name,
                parameter=mutation.field,
                location="body",
                description=(
                    f"Undocumented field {mutation.field!r} was accepted and reflected with value "
                    f"{probe_value!r} for {operation.method} {operation.path}."
                ),
                confidence="high",
                evidence=[
                    _evidence(baseline, "baseline"),
                    _evidence(probe, f"probe:{mutation.mutator}"),
                ],
            )
        return None

    def _add(self, result: InjectionResult, finding: Finding) -> None:
        if finding.fingerprint in self._seen:
            return
        self._seen.add(finding.fingerprint)
        result.findings.append(finding)
        logger.info(
            "injection candidate",
            extra={
                "rule": finding.rule_id,
                "operation": finding.operation_id,
                "parameter": finding.parameter,
            },
        )

    def _count(self, result: InjectionResult, node_id: str) -> None:
        result.request_counts[node_id] = result.request_counts.get(node_id, 0) + 1
