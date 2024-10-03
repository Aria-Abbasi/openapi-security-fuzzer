"""Shared report context so every writer sees the same scan facts."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..findings import Finding, severity_counts


@dataclass
class ReportContext:
    campaign_id: str
    campaign_name: str
    target_url: str
    spec_name: str
    findings: list[Finding]
    stats: dict[str, Any] = field(default_factory=dict)
    started_at: str = ""
    finished_at: str = ""
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def severity_totals(self) -> dict[str, int]:
        totals = severity_counts(self.findings)
        for severity, value in (self.stats.get("by_severity") or {}).items():
            if severity in totals and isinstance(value, int):
                totals[severity] = value
        return totals

    @classmethod
    def from_scan_result(cls, result: Any) -> ReportContext:
        return cls(
            campaign_id=result.campaign_id,
            campaign_name=result.campaign_name,
            target_url=result.target_url,
            spec_name=result.spec_name,
            findings=list(result.findings),
            stats=dict(result.stats),
            started_at=result.started_at,
            finished_at=result.finished_at,
            endpoints=list(result.endpoints),
            errors=list(result.errors),
        )

    @classmethod
    def from_records(
        cls,
        campaign: dict[str, Any],
        findings: list[Finding],
        endpoints: list[dict[str, Any]] | None = None,
    ) -> ReportContext:
        return cls(
            campaign_id=str(campaign.get("id", "")),
            campaign_name=str(campaign.get("name", "campaign")),
            target_url=str(campaign.get("target_url", "")),
            spec_name=str(campaign.get("spec_name", "openapi.json")),
            findings=list(findings),
            stats=dict(campaign.get("stats") or {}),
            started_at=str(campaign.get("started_at") or campaign.get("created_at") or ""),
            finished_at=str(campaign.get("finished_at") or ""),
            endpoints=list(endpoints or []),
            errors=[str(campaign["error"])] if campaign.get("error") else [],
        )
