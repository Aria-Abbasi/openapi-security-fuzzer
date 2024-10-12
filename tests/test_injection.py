"""Injection and mass-assignment detection, plus negative controls."""

from __future__ import annotations

import httpx

from openapi_security_fuzzer.http import HttpExecutor, Identity
from openapi_security_fuzzer.mutators.engine import MutationEngine
from openapi_security_fuzzer.parser.openapi_graph import build_graph
from openapi_security_fuzzer.scanners.injection import InjectionScanner, json_record_count


async def scan_injection(spec, app, identity, seed=7):
    graph = build_graph(spec)
    transport = httpx.ASGITransport(app=app)
    executor = HttpExecutor("http://target", transport=transport, max_requests=300, timeout=5.0)
    try:
        scanner = InjectionScanner(
            graph.ordered_operations, executor, MutationEngine(seed=seed), identity
        )
        result = await scanner.run()
    finally:
        await executor.aclose()
    return result


async def test_injection_scanner_finds_sqli_and_ssti(sample_spec, sample_app, identities) -> None:
    result = await scan_injection(sample_spec, sample_app, identities[0])
    rules = {finding.rule_id for finding in result.findings}
    assert "sqli-boolean" in rules
    assert "sqli-error" in rules
    assert "ssti-template" in rules
    sqli = [
        finding
        for finding in result.findings
        if finding.rule_id == "sqli-boolean" and finding.path == "/search"
    ]
    assert sqli
    assert sqli[0].parameter == "q"
    assert "returned" in sqli[0].description
    ssti = [finding for finding in result.findings if finding.rule_id == "ssti-template"]
    assert ssti
    assert ssti[0].path == "/preview"
    assert ssti[0].identity == "alice"
    assert result.errors == []
    assert result.probes > 0


async def test_injection_scanner_respects_parameter_validation(
    sample_spec, sample_app, identities
) -> None:
    result = await scan_injection(sample_spec, sample_app, identities[0])
    sqli_error = [finding for finding in result.findings if finding.rule_id == "sqli-error"]
    assert sqli_error
    assert sqli_error[0].confidence == "high"
    assert sqli_error[0].location == "query"
    assert sqli_error[0].evidence
    assert sqli_error[0].evidence[0]["response"]["status"] == 200
    assert sqli_error[0].evidence[1]["response"]["status"] == 500


async def test_injection_scanner_reports_no_findings_for_hardened_target(
    hardened_injection_spec, hardened_injection_app
) -> None:
    identity = Identity("alice", {"Authorization": "Bearer alice"})
    result = await scan_injection(hardened_injection_spec, hardened_injection_app, identity)
    assert result.findings == []
    assert result.probes > 0
    assert result.errors == []


async def test_nosql_operator_injection_is_detected(nosqli_spec, nosqli_app) -> None:
    identity = Identity("alice", {"Authorization": "Bearer alice"})
    result = await scan_injection(nosqli_spec, nosqli_app, identity)
    findings = [finding for finding in result.findings if finding.rule_id == "nosqli-operator"]
    assert findings
    assert findings[0].parameter == "owner"
    assert findings[0].severity == "high"


async def test_mass_assignment_is_detected(mass_assignment_spec, mass_assignment_app) -> None:
    identity = Identity("alice", {"Authorization": "Bearer alice"})
    result = await scan_injection(mass_assignment_spec, mass_assignment_app, identity)
    findings = [finding for finding in result.findings if finding.rule_id == "mass-assignment"]
    assert findings
    field = findings[0].parameter
    assert field in {"is_admin", "role", "owner", "balance"}
    assert findings[0].path == "/profile"


def test_json_record_count_handles_nested_lists() -> None:
    assert json_record_count(None) == 0
    assert json_record_count({"results": [1, 2, 3]}) == 3
    assert json_record_count({"a": {"documents": [{"x": [1, 2]}, {"x": [1, 2, 3]}]}}) == 3
    assert json_record_count([{"items": [1]}, {"items": [1, 2, 3, 4]}]) == 4


async def test_injection_scanner_stops_at_budget(sample_spec, sample_app, identities) -> None:
    graph = build_graph(sample_spec)
    transport = httpx.ASGITransport(app=sample_app)
    executor = HttpExecutor("http://target", transport=transport, max_requests=3)
    try:
        scanner = InjectionScanner(
            graph.ordered_operations, executor, MutationEngine(seed=4), identities[0]
        )
        result = await scanner.run()
    finally:
        await executor.aclose()
    assert result.truncated is True
    assert result.probes <= 3
