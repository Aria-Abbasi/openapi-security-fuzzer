"""Finding and rule models shared by scanners and reporters."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITIES = tuple(SEVERITY_ORDER)
CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}
CONFIDENCES = tuple(CONFIDENCE_ORDER)
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


@dataclass(frozen=True)
class Rule:
    """A detection rule with its SARIF metadata."""

    id: str
    name: str
    short_description: str
    full_description: str
    severity: str
    sarif_level: str
    cwe: str
    tags: tuple[str, ...]
    remediation: str

    def sarif_rule(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "shortDescription": {"text": self.short_description},
            "fullDescription": {"text": self.full_description},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{self.cwe.split('-')[-1]}.html",
            "defaultConfiguration": {"level": self.sarif_level},
            "properties": {
                "tags": list(self.tags),
                "security-severity": self.severity,
                "cwe": self.cwe,
                "precision": "high" if self.id.startswith("bola") else "medium",
            },
        }


RULES: dict[str, Rule] = {
    "bola-idor": Rule(
        id="bola-idor",
        name="BrokenObjectLevelAuthorization",
        short_description="Object-level authorization bypass (BOLA/IDOR)",
        full_description=(
            "A second authenticated identity or an unauthenticated client received a successful "
            "response for an object it does not own. The scanner replayed the exact request that "
            "the resource owner used and compared the responses."
        ),
        severity="critical",
        sarif_level="error",
        cwe="CWE-639",
        tags=("security", "authorization", "owasp-api1", "bola"),
        remediation=(
            "Enforce object ownership on every read and write using the authenticated subject, "
            "not an identifier supplied by the client."
        ),
    ),
    "sqli-boolean": Rule(
        id="sqli-boolean",
        name="SqlInjectionDataExpansion",
        short_description="SQL injection widens the result set",
        full_description=(
            "A tautology payload changed the shape of the JSON response and returned more "
            "records than the benign baseline, which indicates user input was concatenated into "
            "the SQL query without parameter binding."
        ),
        severity="critical",
        sarif_level="error",
        cwe="CWE-89",
        tags=("security", "injection", "sql", "owasp-api8"),
        remediation="Use parameterized queries and allow-list searchable columns.",
    ),
    "sqli-error": Rule(
        id="sqli-error",
        name="SqlInjectionErrorBased",
        short_description="SQL metacharacters cause a server error",
        full_description=(
            "A request containing SQL metacharacters produced a 5xx response while the benign "
            "baseline returned 2xx, which is a strong error-based SQL injection signal."
        ),
        severity="high",
        sarif_level="error",
        cwe="CWE-89",
        tags=("security", "injection", "sql"),
        remediation="Parameterize queries and return generic 4xx errors for invalid filters.",
    ),
    "nosqli-operator": Rule(
        id="nosqli-operator",
        name="NoSqlOperatorInjection",
        short_description="JSON operator injection alters query results",
        full_description=(
            "A request body field was replaced with a Mongo-style operator object and the target "
            "returned a different or larger result set than the scalar baseline."
        ),
        severity="high",
        sarif_level="error",
        cwe="CWE-943",
        tags=("security", "injection", "nosql"),
        remediation="Validate scalar field types and never pass request bodies directly to query operators.",
    ),
    "ssti-template": Rule(
        id="ssti-template",
        name="ServerSideTemplateInjection",
        short_description="Server-side template expression was evaluated",
        full_description=(
            "A template expression such as {{7*7}} was rendered by the server; the expected "
            "arithmetic marker appeared in the response while the benign baseline did not contain it."
        ),
        severity="critical",
        sarif_level="error",
        cwe="CWE-1336",
        tags=("security", "injection", "template", "rce"),
        remediation="Do not render user-controlled templates; use a sandbox and fixed template names.",
    ),
    "mass-assignment": Rule(
        id="mass-assignment",
        name="MassAssignment",
        short_description="Privileged field accepted and reflected by the API",
        full_description=(
            "Extra fields that are not part of the documented request schema were added to a "
            "request body and the API echoed them back, showing the payload was bound to the model."
        ),
        severity="high",
        sarif_level="warning",
        cwe="CWE-915",
        tags=("security", "mass-assignment", "owasp-api3"),
        remediation="Bind requests to explicit allow-listed schemas and reject unknown fields.",
    ),
}


@dataclass
class Finding:
    """A single confirmed or suspected vulnerability."""

    rule_id: str
    title: str
    severity: str
    confidence: str
    method: str
    path: str
    operation_id: str
    identity: str
    parameter: str
    location: str
    description: str
    remediation: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(f"invalid severity: {self.severity}")
        if self.confidence not in CONFIDENCE_ORDER:
            raise ValueError(f"invalid confidence: {self.confidence}")
        if self.rule_id not in RULES:
            raise ValueError(f"unknown rule: {self.rule_id}")
        if not self.fingerprint:
            digest = hashlib.sha256(
                f"{self.rule_id}|{self.method}|{self.path}|{self.parameter}|{self.identity}".encode()
            ).hexdigest()
            self.fingerprint = digest[:32]

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    @property
    def sarif_level(self) -> str:
        return SARIF_LEVEL[self.severity]

    def sort_key(self) -> tuple[int, str, str, str]:
        return (SEVERITY_ORDER[self.severity], self.path, self.method, self.parameter)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "method": self.method,
            "path": self.path,
            "operation_id": self.operation_id,
            "identity": self.identity,
            "parameter": self.parameter,
            "location": self.location,
            "description": self.description,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Finding:
        return cls(
            rule_id=payload["rule_id"],
            title=payload["title"],
            severity=payload["severity"],
            confidence=payload["confidence"],
            method=payload["method"],
            path=payload["path"],
            operation_id=payload.get("operation_id", ""),
            identity=payload.get("identity", "unknown"),
            parameter=payload.get("parameter", ""),
            location=payload.get("location", "body"),
            description=payload.get("description", ""),
            remediation=payload.get("remediation", ""),
            evidence=list(payload.get("evidence", [])),
            fingerprint=payload.get("fingerprint", ""),
        )


def make_finding(
    rule_id: str,
    *,
    method: str,
    path: str,
    operation_id: str = "",
    identity: str = "anonymous",
    parameter: str = "",
    location: str = "body",
    description: str,
    confidence: str = "high",
    severity: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
    title: str | None = None,
) -> Finding:
    """Build a finding with rule defaults and a deterministic fingerprint."""

    rule = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        title=title or rule.short_description,
        severity=severity or rule.severity,
        confidence=confidence,
        method=method.upper(),
        path=path,
        operation_id=operation_id,
        identity=identity,
        parameter=parameter,
        location=location,
        description=description,
        remediation=rule.remediation,
        evidence=evidence or [],
    )


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    return counts
