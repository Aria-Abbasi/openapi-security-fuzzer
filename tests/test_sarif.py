"""SARIF 2.1.0 structure and validation."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from openapi_security_fuzzer.findings import RULES
from openapi_security_fuzzer.http import HttpExchange, HttpRequest, HttpResponse
from openapi_security_fuzzer.reporters import ReportContext, build_sarif, validate_sarif, write_sarif


def exchange(identity: str, status: int, body: str) -> dict:
    return HttpExchange(
        identity=identity,
        request=HttpRequest(
            method="GET",
            url="http://target/items/7",
            headers={"authorization": f"Bearer {identity}-token"},
            body=None,
        ),
        response=HttpResponse(
            status=status,
            headers={"content-type": "application/json"},
            text=body,
            elapsed_ms=1.25,
        ),
    ).to_dict()


def context(finding_factory) -> ReportContext:
    findings = [
        finding_factory(
            evidence=[
                exchange("alice", 200, '{"id": 7, "owner": "alice"}'),
                exchange("bob", 200, '{"id": 7, "owner": "alice"}'),
            ]
        ),
        finding_factory(
            rule_id="sqli-boolean",
            method="GET",
            path="/search",
            parameter="q",
            location="query",
            identity="alice",
            description="Tautology payload expanded the result set from 1 to 5 rows.",
            confidence="high",
        ),
    ]
    return ReportContext(
        campaign_id="campaign-123",
        campaign_name="sample target scan",
        target_url="http://target",
        spec_name="openapi.json",
        findings=findings,
        stats={"requests": 42, "truncated": False, "by_severity": {"critical": 2}},
        started_at="2024-09-24T03:12:00+00:00",
        finished_at="2024-09-24T03:12:09+00:00",
        errors=["baseline returned HTTP 404 for one consumer"],
    )


def test_sarif_document_has_required_21_fields(finding_factory) -> None:
    document = build_sarif(context(finding_factory))
    assert validate_sarif(document) == []
    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-2.1.0.json")
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "openapi-security-fuzzer"
    assert {rule["id"] for rule in driver["rules"]} == set(RULES)
    assert len(run["results"]) == 2
    first = run["results"][0]
    assert first["ruleId"] == "bola-idor"
    assert first["level"] == "error"
    assert first["message"]["text"]
    assert first["partialFingerprints"]["primaryLocationLineHash"]
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert "%7Bitem_id%7D" in first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert run["invocations"][0]["startTimeUtc"] == "2024-09-24T03:12:00Z"
    assert run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]


def test_sarif_rule_indices_match_declared_rules(finding_factory) -> None:
    document = build_sarif(context(finding_factory))
    rules = document["runs"][0]["tool"]["driver"]["rules"]
    for result in document["runs"][0]["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in ("error", "warning", "note")


def test_sarif_is_serializable_and_written_to_disk(tmp_path: Path, finding_factory) -> None:
    destination = write_sarif(context(finding_factory), tmp_path / "reports" / "sarif.json")
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert validate_sarif(payload) == []
    assert payload["runs"][0]["properties"]["campaignId"] == "campaign-123"


def test_validator_rejects_broken_documents(finding_factory) -> None:
    document = build_sarif(context(finding_factory))
    missing_version = copy.deepcopy(document)
    del missing_version["version"]
    assert any("version" in error for error in validate_sarif(missing_version))

    unknown_rule = copy.deepcopy(document)
    unknown_rule["runs"][0]["results"][0]["ruleId"] = "not-a-rule"
    assert any("does not match" in error for error in validate_sarif(unknown_rule))

    missing_message = copy.deepcopy(document)
    del missing_message["runs"][0]["results"][0]["message"]
    assert any("message.text" in error for error in validate_sarif(missing_message))

    missing_locations = copy.deepcopy(document)
    missing_locations["runs"][0]["results"][0]["locations"] = []
    assert any("locations" in error for error in validate_sarif(missing_locations))

    duplicate = copy.deepcopy(document)
    duplicate["runs"][0]["tool"]["driver"]["rules"].append(
        copy.deepcopy(duplicate["runs"][0]["tool"]["driver"]["rules"][0])
    )
    assert any("duplicate rule" in error for error in validate_sarif(duplicate))


def test_validator_rejects_non_object_input() -> None:
    assert validate_sarif([]) == ["SARIF document must be a JSON object"]
    assert any("runs" in error for error in validate_sarif({"version": "2.1.0"}))
