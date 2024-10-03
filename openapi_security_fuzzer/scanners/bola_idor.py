"""Multi-identity BOLA/IDOR replay scanner.

The scanner creates a resource as the owner identity, reads or mutates it as
the owner to establish a baseline, then creates a fresh resource for each probe
identity and replays the exact same consumer request. A 2xx response for an
identity that does not own the resource is a finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..errors import RequestBudgetExceeded, TransportFailure
from ..findings import Finding, make_finding
from ..http import ANONYMOUS, HttpExchange, HttpExecutor, Identity
from ..logging_setup import get_logger
from ..parser.openapi_graph import Edge, OpenAPIGraph, Operation
from .requests import RequestPlan

logger = get_logger("scanners.bola_idor")
_ID_KEY = re.compile(r"^(id|uuid|key|.*_id|.*Id)$")
_PROBE_SUFFIX = re.compile(r"-osf-probe-\d+$")
_SUCCESS = range(200, 300)


@dataclass
class BolaResult:
    findings: list[Finding] = field(default_factory=list)
    probed: set[str] = field(default_factory=set)
    request_counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    replays: int = 0
    created: int = 0
    truncated: bool = False


def _normalized(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _normalized(child)
            for key, child in value.items()
            if not _ID_KEY.match(str(key))
        }
    if isinstance(value, list):
        return [_normalized(item) for item in value]
    if isinstance(value, str):
        return _PROBE_SUFFIX.sub("", value)
    return value


def _evidence(exchange: HttpExchange, label: str) -> dict[str, Any]:
    payload = exchange.to_dict()
    payload["label"] = label
    return payload


class BolaScanner:
    def __init__(
        self,
        graph: OpenAPIGraph,
        executor: HttpExecutor,
        identities: list[Identity],
        *,
        max_producers: int = 4,
        resource_prefix: str = "osf-probe",
    ) -> None:
        self.graph = graph
        self.executor = executor
        self.identities = list(identities)
        self.max_producers = max_producers
        self.resource_prefix = resource_prefix
        self._sequence = 0

    def _next_sequence(self) -> int:
        self._sequence += 1
        return self._sequence

    async def run(self) -> BolaResult:
        result = BolaResult()
        authenticated = [identity for identity in self.identities if identity.authenticated]
        if not authenticated:
            result.skipped.append("no authenticated identity configured; BOLA replay needs an owner")
            return result
        owner = authenticated[0]
        probes: list[Identity] = [identity for identity in authenticated[1:]]
        probes.append(ANONYMOUS)
        producers = self._select_producers()
        if not producers:
            result.skipped.append("graph has no producer operation with consumer edges")
            return result

        for producer in producers:
            for edge in self.graph.outgoing(producer.node_id):
                consumer = self.graph.operations[edge.target]
                if not consumer.auth_required:
                    result.skipped.append(
                        f"consumer {consumer.node_id} does not declare authentication; "
                        "BOLA replay requires an authenticated contract"
                    )
                    continue
                try:
                    baseline = await self._probe_consumer(producer, consumer, edge, owner, probes, result)
                except RequestBudgetExceeded as exc:
                    result.errors.append(str(exc))
                    result.truncated = True
                    return result
                if baseline is not None:
                    self._evaluate(baseline, result)
        result.findings.sort(key=lambda finding: finding.sort_key())
        return result

    def _select_producers(self) -> list[Operation]:
        producers: list[Operation] = []
        for node_id in self.graph.execution_order:
            operation = self.graph.operations[node_id]
            if operation.method != "POST":
                continue
            if not operation.is_producer or not self.graph.outgoing(node_id):
                continue
            producers.append(operation)
            if len(producers) >= self.max_producers:
                break
        return producers

    def _decorate_body(self, operation: Operation, body: Any, suffix: int) -> Any:
        if not isinstance(body, dict):
            return body
        decorated = dict(body)
        for key in ("name", "title", "slug", "label"):
            if isinstance(decorated.get(key), str):
                decorated[key] = f"{decorated[key]}-{self.resource_prefix}-{suffix}"
        return decorated

    async def _create(
        self,
        producer: Operation,
        identity: Identity,
        result: BolaResult,
        *,
        suffix: int,
        retry_on_conflict: bool = False,
    ) -> tuple[Any, HttpExchange] | None:
        attempts = 2 if retry_on_conflict else 1
        current_suffix = suffix
        for attempt in range(attempts):
            plan = RequestPlan.for_operation(producer)
            if plan.has_body:
                plan.body = self._decorate_body(producer, plan.body, current_suffix)
            self._count(result, producer.node_id)
            result.probed.add(producer.node_id)
            try:
                exchange = await plan.execute(self.executor, identity)
            except TransportFailure as exc:
                result.errors.append(str(exc))
                return None
            result.created += 1
            if exchange.response.status in _SUCCESS:
                body = exchange.response.json()
                extracted = producer.extract_identifier(body)
                if extracted is None:
                    result.errors.append(
                        f"producer {producer.node_id} response had no extractable identifier"
                    )
                    return None
                spec, value = extracted
                return value, exchange
            if (
                retry_on_conflict
                and attempt < attempts - 1
                and exchange.response.status in (409, 422)
            ):
                current_suffix = self._next_sequence()
                continue
            result.errors.append(
                f"producer {producer.node_id} returned HTTP {exchange.response.status} for {identity.name}"
            )
            return None
        return None

    async def _probe_consumer(
        self,
        producer: Operation,
        consumer: Operation,
        edge: Edge,
        owner: Identity,
        probes: list[Identity],
        result: BolaResult,
    ) -> dict[str, Any] | None:
        if producer.path_parameters:
            result.skipped.append(
                f"producer {producer.node_id} requires path parameters and cannot be seeded"
            )
            return None
        suffix = self._next_sequence()
        created = await self._create(producer, owner, result, suffix=suffix)
        if created is None:
            return None
        owner_id, create_exchange = created
        owner_plan = RequestPlan.for_operation(consumer, path_values={edge.parameter: owner_id})
        self._count(result, consumer.node_id)
        result.probed.add(consumer.node_id)
        try:
            owner_exchange = await owner_plan.execute(self.executor, owner)
        except TransportFailure as exc:
            result.errors.append(str(exc))
            return None
        if owner_exchange.response.status not in _SUCCESS:
            result.skipped.append(
                f"baseline {consumer.node_id} returned HTTP {owner_exchange.response.status}"
            )
            return None
        owner_body = owner_exchange.response.json()

        qualifying: list[tuple[Identity, HttpExchange, Any]] = []
        for probe in probes:
            probe_created = await self._create(
                producer, owner, result, suffix=suffix, retry_on_conflict=True
            )
            if probe_created is None:
                continue
            probe_id, _ = probe_created
            plan = RequestPlan.for_operation(consumer, path_values={edge.parameter: probe_id})
            self._count(result, consumer.node_id)
            try:
                probe_exchange = await plan.execute(self.executor, probe)
            except TransportFailure as exc:
                result.errors.append(str(exc))
                continue
            result.replays += 1
            if probe_exchange.response.status in _SUCCESS:
                qualifying.append((probe, probe_exchange, probe_exchange.response.json()))
        if not qualifying:
            return None
        return {
            "producer": producer,
            "consumer": consumer,
            "edge": edge,
            "owner_body": owner_body,
            "owner_exchange": owner_exchange,
            "create_exchange": create_exchange,
            "qualifying": qualifying,
        }

    def _evaluate(self, baseline: dict[str, Any], result: BolaResult) -> None:
        consumer: Operation = baseline["consumer"]
        edge: Edge = baseline["edge"]
        owner_exchange: HttpExchange = baseline["owner_exchange"]
        owner_body = baseline["owner_body"]
        owner_name = owner_exchange.identity
        for probe, probe_exchange, probe_body in baseline["qualifying"]:
            identical = (
                owner_body is not None
                and probe_body is not None
                and _normalized(owner_body) == _normalized(probe_body)
            )
            if identical:
                severity = "critical"
                confidence = "high"
                detail = "the same object fields (ignoring identifier keys) were returned"
            elif probe_body is None:
                severity = "high"
                confidence = "medium"
                detail = "the request succeeded with an empty body"
            else:
                severity = "high"
                confidence = "medium"
                detail = (
                    "the request succeeded, although the response body differed from the owner baseline"
                )
            description = (
                f"Identity '{probe.name}' replayed {consumer.method} {consumer.path} for a resource "
                f"created by '{owner_name}' and received HTTP {probe_exchange.response.status}; "
                f"{detail}."
            )
            evidence = [
                _evidence(baseline["create_exchange"], f"owner-create:{owner_name}"),
                _evidence(owner_exchange, f"owner-baseline:{owner_name}"),
                _evidence(probe_exchange, f"replay:{probe.name}"),
            ]
            finding = make_finding(
                "bola-idor",
                method=consumer.method,
                path=consumer.path,
                operation_id=consumer.operation_id,
                identity=probe.name,
                parameter=edge.parameter,
                location="path",
                description=description,
                confidence=confidence,
                severity=severity,
                evidence=evidence,
            )
            result.findings.append(finding)
            logger.info(
                "bola candidate",
                extra={
                    "operation": consumer.node_id,
                    "identity": probe.name,
                    "status": probe_exchange.response.status,
                    "severity": severity,
                },
            )

    def _count(self, result: BolaResult, node_id: str) -> None:
        result.request_counts[node_id] = result.request_counts.get(node_id, 0) + 1
