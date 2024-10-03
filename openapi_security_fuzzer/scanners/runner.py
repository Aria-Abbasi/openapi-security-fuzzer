"""Scan orchestration: graph, mutations, scanners, findings and statistics."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from ..errors import RequestBudgetExceeded
from ..findings import SEVERITIES, Finding, severity_counts
from ..http import ANONYMOUS, HttpExecutor, Identity
from ..logging_setup import get_logger
from ..mutators.engine import MutationEngine
from ..parser.openapi_graph import OpenAPIGraph, build_graph
from .bola_idor import BolaScanner
from .injection import InjectionScanner

logger = get_logger("scanners.runner")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class ScanConfig:
    """Everything needed to execute one scan."""

    spec: dict[str, Any] | str
    target_url: str
    identities: list[Identity] = field(default_factory=list)
    seed: int = 1337
    max_requests: int = 500
    timeout: float = 10.0
    max_mutations_per_field: int = 16
    transport: httpx.AsyncBaseTransport | None = None
    spec_name: str = "openapi.json"
    campaign_name: str | None = None
    campaign_id: str | None = None
    scan_injection: bool = True
    scan_bola: bool = True


@dataclass
class ScanResult:
    """A completed scan, independent of how it is persisted or rendered."""

    campaign_id: str
    campaign_name: str
    target_url: str
    spec_name: str
    graph: OpenAPIGraph
    findings: list[Finding]
    endpoints: list[dict[str, Any]]
    stats: dict[str, Any]
    started_at: str
    finished_at: str
    errors: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "campaign_name": self.campaign_name,
            "target_url": self.target_url,
            "spec_name": self.spec_name,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "truncated": self.truncated,
            "errors": list(self.errors),
            "skipped": list(self.skipped),
            "stats": self.stats,
            "endpoints": self.endpoints,
            "findings": [finding.to_dict() for finding in self.findings],
        }


class ScanRunner:
    def __init__(self, config: ScanConfig) -> None:
        if not config.target_url.startswith(("http://", "https://")):
            raise ValueError("target_url must start with http:// or https://")
        if config.max_requests < 1:
            raise ValueError("max_requests must be positive")
        self.config = config

    async def run(self) -> ScanResult:
        started_at = _utc_now()
        started = time.perf_counter()
        graph = build_graph(self.config.spec, base_url=self.config.target_url)
        engine = MutationEngine(
            seed=self.config.seed,
            max_per_field=self.config.max_mutations_per_field,
        )
        identities = list(self.config.identities)
        primary = next((identity for identity in identities if identity.authenticated), ANONYMOUS)
        executor = HttpExecutor(
            self.config.target_url,
            transport=self.config.transport,
            timeout=self.config.timeout,
            max_requests=self.config.max_requests,
        )
        findings: list[Finding] = []
        errors: list[str] = []
        skipped: list[str] = []
        probed: set[str] = set()
        request_counts: dict[str, int] = {}
        injection_probes = 0
        bola_replays = 0
        truncated = False
        try:
            if self.config.scan_injection:
                injection = await InjectionScanner(
                    graph.ordered_operations, executor, engine, primary
                ).run()
                findings.extend(injection.findings)
                errors.extend(injection.errors)
                skipped.extend(injection.skipped)
                probed |= injection.probed
                injection_probes = injection.probes
                truncated = truncated or injection.truncated
                _merge_counts(request_counts, injection.request_counts)
            if self.config.scan_bola:
                bola = await BolaScanner(graph, executor, identities).run()
                findings.extend(bola.findings)
                errors.extend(bola.errors)
                skipped.extend(bola.skipped)
                probed |= bola.probed
                bola_replays = bola.replays
                truncated = truncated or bola.truncated
                _merge_counts(request_counts, bola.request_counts)
        except RequestBudgetExceeded as exc:
            errors.append(str(exc))
            truncated = True
        finally:
            requests_made = executor.request_count
            await executor.aclose()

        unique: dict[str, Finding] = {}
        for finding in findings:
            current = unique.get(finding.fingerprint)
            if current is None:
                unique[finding.fingerprint] = finding
        ordered_findings = sorted(unique.values(), key=lambda finding: finding.sort_key())
        counts = severity_counts(ordered_findings)
        endpoints = self._endpoint_stats(graph, engine, probed, request_counts)
        mutations_total = sum(item["mutation_count"] for item in endpoints)
        finished_at = _utc_now()
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        coverage = (
            round(len(probed) / len(graph.operations) * 100.0, 2) if graph.operations else 0.0
        )
        stats: dict[str, Any] = {
            "seed": self.config.seed,
            "requests": requests_made,
            "operations": len(graph.operations),
            "edges": len(graph.edges),
            "mutations": mutations_total,
            "injection_probes": injection_probes,
            "bola_replays": bola_replays,
            "findings": len(ordered_findings),
            "by_severity": counts,
            "by_rule": _rule_counts(ordered_findings),
            "coverage_percent": coverage,
            "probed_operations": len(probed),
            "duration_ms": duration_ms,
            "truncated": truncated,
            "errors": len(errors),
            "skipped": len(skipped),
        }
        logger.info(
            "scan complete",
            extra={
                "target": self.config.target_url,
                "requests": requests_made,
                "findings": len(ordered_findings),
                "duration_ms": duration_ms,
            },
        )
        campaign_name = self.config.campaign_name or f"{graph.title} scan"
        return ScanResult(
            campaign_id=self.config.campaign_id or uuid.uuid4().hex,
            campaign_name=campaign_name,
            target_url=self.config.target_url,
            spec_name=self.config.spec_name,
            graph=graph,
            findings=ordered_findings,
            endpoints=endpoints,
            stats=stats,
            started_at=started_at,
            finished_at=finished_at,
            errors=errors,
            skipped=skipped,
            truncated=truncated,
        )

    def _endpoint_stats(
        self,
        graph: OpenAPIGraph,
        engine: MutationEngine,
        probed: set[str],
        request_counts: dict[str, int],
    ) -> list[dict[str, Any]]:
        endpoints: list[dict[str, Any]] = []
        for index, node_id in enumerate(graph.execution_order):
            operation = graph.operations[node_id]
            endpoints.append(
                {
                    "node_id": node_id,
                    "operation_id": operation.operation_id,
                    "method": operation.method,
                    "path": operation.path,
                    "execution_index": index,
                    "auth_required": operation.auth_required,
                    "mutation_count": len(engine.mutations_for_operation(operation)),
                    "request_count": request_counts.get(node_id, 0),
                    "probed": node_id in probed,
                }
            )
        return endpoints


def _merge_counts(target: dict[str, int], source: dict[str, int]) -> None:
    for key, value in source.items():
        target[key] = target.get(key, 0) + value


def _rule_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {rule_id: 0 for rule_id in sorted({finding.rule_id for finding in findings})}
    for finding in findings:
        counts[finding.rule_id] += 1
    return counts


__all__ = ["ScanConfig", "ScanResult", "ScanRunner", "SEVERITIES"]
