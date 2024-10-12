"""End-to-end: scan the bundled vulnerable target and persist real results."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
from conftest import ALICE_PASSWORD, BOB_PASSWORD

from openapi_security_fuzzer.http import Identity
from openapi_security_fuzzer.reporters import ReportContext, build_sarif, validate_sarif
from openapi_security_fuzzer.sample_target.app import create_app
from openapi_security_fuzzer.scanners.runner import ScanConfig, ScanRunner
from openapi_security_fuzzer.server.db import Database


async def login(client: httpx.AsyncClient, username: str, password: str) -> str:
    response = await client.post(
        "/auth/token", json={"username": username, "password": password}
    )
    assert response.status_code == 200
    return str(response.json()["access_token"])


async def build_identities(app, secret: str) -> tuple[list[Identity], httpx.ASGITransport]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://target") as client:
        alice = await login(client, "alice", ALICE_PASSWORD)
        bob = await login(client, "bob", BOB_PASSWORD)
    return [
        Identity("alice", {"Authorization": f"Bearer {alice}"}),
        Identity("bob", {"Authorization": f"Bearer {bob}"}),
    ], transport


async def test_end_to_end_scan_detects_seeded_bola_and_sqli(sample_spec, tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "target.db", secret="e2e-secret")
    identities, transport = await build_identities(app, "e2e-secret")
    config = ScanConfig(
        spec=sample_spec,
        target_url="http://target",
        identities=identities,
        seed=2024,
        max_requests=400,
        max_mutations_per_field=14,
        transport=transport,
        spec_name="sample_target/openapi.json",
        campaign_name="End to end sample target",
    )
    result = await ScanRunner(config).run()
    rules = {finding.rule_id for finding in result.findings}
    assert "bola-idor" in rules, [finding.to_dict() for finding in result.findings]
    assert rules & {"sqli-boolean", "sqli-error"}, result.findings
    assert "ssti-template" in rules
    bola_get = [
        finding
        for finding in result.findings
        if finding.rule_id == "bola-idor"
        and finding.method == "GET"
        and finding.path == "/items/{item_id}"
    ]
    assert bola_get
    assert bola_get[0].identity == "bob"
    assert bola_get[0].evidence[0]["response"]["status"] == 201
    assert result.stats["edges"] == 3
    assert result.stats["requests"] > 0
    assert result.truncated is False
    assert result.stats["findings"] == len(result.findings)

    context = ReportContext.from_scan_result(result)
    document = build_sarif(context)
    assert validate_sarif(document) == []
    result_ids = {entry["ruleId"] for entry in document["runs"][0]["results"]}
    assert "bola-idor" in result_ids
    assert result_ids & {"sqli-boolean", "sqli-error"}

    database = Database(tmp_path / "campaigns.db")
    database.migrate()
    database.create_campaign(
        campaign_id=result.campaign_id,
        name=result.campaign_name,
        target_url=result.target_url,
        spec_name=result.spec_name,
        spec=sample_spec,
        seed=2024,
        status="completed",
    )
    database.update_campaign(
        result.campaign_id,
        started_at=result.started_at,
        finished_at=result.finished_at,
        stats=result.stats,
    )
    database.replace_operations(result.campaign_id, result.endpoints)
    database.replace_findings(result.campaign_id, result.findings)
    assert database.count_findings(result.campaign_id) == len(result.findings)
    persisted = database.list_findings(result.campaign_id, limit=100, offset=0)
    assert any(item["rule_id"] == "bola-idor" for item in persisted)
    assert any(item["evidence"] for item in persisted)


async def test_scan_is_deterministic_for_a_fixed_seed(sample_spec, tmp_path: Path) -> None:
    async def run_once(index: int) -> list[str]:
        app = create_app(db_path=tmp_path / f"target-{index}.db", secret="seed-secret")
        identities, transport = await build_identities(app, "seed-secret")
        result = await ScanRunner(
            ScanConfig(
                spec=sample_spec,
                target_url="http://target",
                identities=identities,
                seed=99,
                max_requests=400,
                transport=transport,
            )
        ).run()
        return sorted(finding.fingerprint for finding in result.findings)

    first = await run_once(1)
    second = await run_once(2)
    assert first == second
    assert first


async def test_scan_truncates_at_request_budget(sample_spec, tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "budget.db", secret="budget-secret")
    identities, transport = await build_identities(app, "budget-secret")
    result = await ScanRunner(
        ScanConfig(
            spec=sample_spec,
            target_url="http://target",
            identities=identities,
            seed=5,
            max_requests=4,
            transport=transport,
        )
    ).run()
    assert result.truncated is True
    assert result.stats["requests"] <= 4
    assert result.errors


async def test_scan_handles_unreachable_target(sample_spec) -> None:
    result = await ScanRunner(
        ScanConfig(
            spec=sample_spec,
            target_url="http://127.0.0.1:9",
            identities=[Identity("alice", {"Authorization": "Bearer alice"})],
            seed=5,
            max_requests=10,
            timeout=0.5,
        )
    ).run()
    assert result.truncated is False
    assert result.findings == []
    assert result.errors


async def test_scan_result_serializes_to_json(sample_spec, tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "json.db", secret="json-secret")
    identities, transport = await build_identities(app, "json-secret")
    result = await ScanRunner(
        ScanConfig(
            spec=sample_spec,
            target_url="http://target",
            identities=identities,
            seed=7,
            transport=transport,
        )
    ).run()
    payload = json.loads(json.dumps(result.to_dict()))
    assert payload["campaign_id"] == result.campaign_id
    assert isinstance(payload["endpoints"], list)
    assert isinstance(payload["findings"], list)
