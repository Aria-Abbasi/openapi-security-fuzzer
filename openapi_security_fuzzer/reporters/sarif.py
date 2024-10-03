"""SARIF 2.1.0 output.

The document follows the OASIS SARIF 2.1.0 object model: version, schema URL,
one run, a tool driver with unique rules, and results that reference a rule by
id and index with message, level, location and a stable fingerprint.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from ..config import VERSION
from ..findings import RULES
from .base import ReportContext

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVELS = ("none", "note", "warning", "error")


def _utc_z(value: str) -> str:
    if not value:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _artifact_uri(target_url: str, path: str) -> str:
    base = target_url.rstrip("/")
    suffix = path if path.startswith("/") else "/" + path
    return base + quote(suffix, safe="/._~-")


def build_sarif(context: ReportContext) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document for a report context."""

    rule_ids = sorted(RULES)
    rule_index = {rule_id: index for index, rule_id in enumerate(rule_ids)}
    rules = [RULES[rule_id].sarif_rule() for rule_id in rule_ids]
    results: list[dict[str, Any]] = []
    for finding in context.findings:
        uri = _artifact_uri(context.target_url, finding.path)
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index[finding.rule_id],
                "level": finding.sarif_level,
                "message": {
                    "text": f"{finding.title}: {finding.description}",
                    "markdown": f"**{finding.title}**\n\n{finding.description}",
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri, "uriBaseId": "TARGET"},
                            "region": {"startLine": 1, "startColumn": 1},
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": finding.operation_id
                                or f"{finding.method} {finding.path}",
                                "kind": "member",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": finding.fingerprint,
                },
                "properties": {
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "identity": finding.identity,
                    "parameter": finding.parameter,
                    "parameterLocation": finding.location,
                    "remediation": finding.remediation,
                },
            }
        )
    notifications = [
        {
            "level": "warning",
            "message": {"text": message},
            "descriptor": {"id": "scan-notice"},
        }
        for message in context.errors[:20]
        if isinstance(message, str)
    ]
    invocation: dict[str, Any] = {
        "executionSuccessful": not bool(context.stats.get("truncated", False)),
        "startTimeUtc": _utc_z(context.started_at),
        "endTimeUtc": _utc_z(context.finished_at),
        "toolExecutionNotifications": notifications,
    }
    document: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "openapi-security-fuzzer",
                        "semanticVersion": VERSION,
                        "informationUri": "https://github.com/Aria-Abbasi/openapi-security-fuzzer",
                        "rules": rules,
                    }
                },
                "originalUriBaseIds": {
                    "TARGET": {"uri": context.target_url.rstrip("/") + "/"},
                },
                "artifacts": [],
                "invocations": [invocation],
                "results": results,
                "properties": {
                    "campaignId": context.campaign_id,
                    "campaignName": context.campaign_name,
                    "specName": context.spec_name,
                    "stats": context.stats,
                },
            }
        ],
    }
    return document


def validate_sarif(document: Any) -> list[str]:
    """Validate the SARIF fields this tool promises to emit."""

    errors: list[str] = []
    if not isinstance(document, dict):
        return ["SARIF document must be a JSON object"]
    if document.get("version") != SARIF_VERSION:
        errors.append(f"version must be {SARIF_VERSION!r}")
    if not isinstance(document.get("$schema"), str) or not document["$schema"]:
        errors.append("$schema must be a non-empty string")
    runs = document.get("runs")
    if not isinstance(runs, list) or not runs:
        errors.append("runs must be a non-empty array")
        return errors
    for run_index, run in enumerate(runs):
        prefix = f"runs[{run_index}]"
        if not isinstance(run, dict):
            errors.append(f"{prefix} must be an object")
            continue
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        if not isinstance(driver, dict):
            errors.append(f"{prefix}.tool.driver must be an object")
            continue
        if not driver.get("name"):
            errors.append(f"{prefix}.tool.driver.name is required")
        rules = driver.get("rules")
        if not isinstance(rules, list) or not rules:
            errors.append(f"{prefix}.tool.driver.rules must be a non-empty array")
            return errors
        seen_rule_ids: set[str] = set()
        for rule_index, rule in enumerate(rules):
            rprefix = f"{prefix}.tool.driver.rules[{rule_index}]"
            if not isinstance(rule, dict):
                errors.append(f"{rprefix} must be an object")
                continue
            rule_id = rule.get("id")
            if not isinstance(rule_id, str) or not rule_id:
                errors.append(f"{rprefix}.id is required")
                continue
            if rule_id in seen_rule_ids:
                errors.append(f"duplicate rule id {rule_id}")
            seen_rule_ids.add(rule_id)
            if not rule.get("name"):
                errors.append(f"{rprefix}.name is required")
            short = rule.get("shortDescription")
            if not isinstance(short, dict) or not short.get("text"):
                errors.append(f"{rprefix}.shortDescription.text is required")
            level = (rule.get("defaultConfiguration") or {}).get("level")
            if level not in SARIF_LEVELS:
                errors.append(f"{rprefix}.defaultConfiguration.level is invalid")
        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"{prefix}.results must be an array")
            continue
        for result_index, result in enumerate(results):
            rprefix = f"{prefix}.results[{result_index}]"
            if not isinstance(result, dict):
                errors.append(f"{rprefix} must be an object")
                continue
            rule_id = result.get("ruleId")
            if rule_id not in seen_rule_ids:
                errors.append(f"{rprefix}.ruleId {rule_id!r} does not match a driver rule")
            if result.get("level") not in SARIF_LEVELS:
                errors.append(f"{rprefix}.level is invalid")
            message = result.get("message")
            if not isinstance(message, dict) or not message.get("text"):
                errors.append(f"{rprefix}.message.text is required")
            locations = result.get("locations")
            if not isinstance(locations, list) or not locations:
                errors.append(f"{rprefix}.locations must be a non-empty array")
                continue
            first_location = locations[0]
            physical = (
                first_location.get("physicalLocation")
                if isinstance(first_location, dict)
                else None
            )
            artifact = physical.get("artifactLocation") if isinstance(physical, dict) else None
            if not isinstance(artifact, dict) or not artifact.get("uri"):
                errors.append(f"{rprefix}.locations[0].physicalLocation.artifactLocation.uri is required")
            region = physical.get("region") if isinstance(physical, dict) else None
            if not isinstance(region, dict) or not isinstance(region.get("startLine"), int):
                errors.append(f"{rprefix}.locations[0].physicalLocation.region.startLine is required")
        invocations = run.get("invocations")
        if not isinstance(invocations, list) or not invocations:
            errors.append(f"{prefix}.invocations must be a non-empty array")
    return errors


def write_sarif(context: ReportContext, path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = build_sarif(context)
    errors = validate_sarif(document)
    if errors:
        raise ValueError("refusing to write invalid SARIF: " + "; ".join(errors))
    destination.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return destination
