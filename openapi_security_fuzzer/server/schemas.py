"""Pydantic request and response schemas for the campaign API."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

IDENTITY_NAME = re.compile(r"^[A-Za-z0-9_-]+$")
HEADER_NAME = re.compile(r"^[A-Za-z0-9-]+$")
SEVERITY_PATTERN = "^(critical|high|medium|low|info)$"


class IdentityPayload(BaseModel):
    """One caller identity supplied for a single scan execution."""

    name: str = Field(min_length=1, max_length=32, pattern=IDENTITY_NAME.pattern)
    header: str = Field(default="Authorization", min_length=1, max_length=64)
    value: str = Field(min_length=1, max_length=4096)

    model_config = ConfigDict(extra="forbid")

    @field_validator("header")
    @classmethod
    def validate_header(cls, value: str) -> str:
        if not HEADER_NAME.match(value):
            raise ValueError("header must contain only letters, digits and dashes")
        return value


class CampaignCreate(BaseModel):
    """Create a campaign from an inline OpenAPI document."""

    name: str = Field(min_length=3, max_length=80)
    target_url: str = Field(min_length=8, max_length=2048)
    spec: dict[str, Any]
    spec_name: str | None = Field(default=None, max_length=120)
    seed: int = Field(default=1337, ge=0, le=2**32 - 1)
    identities: list[IdentityPayload] = Field(default_factory=list, max_length=5)
    execute: bool = True
    max_requests: int = Field(default=400, ge=10, le=5000)

    model_config = ConfigDict(extra="forbid")

    @field_validator("target_url")
    @classmethod
    def validate_target(cls, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("target_url must use http or https")
        if not parsed.netloc:
            raise ValueError("target_url must include a host")
        if parsed.username or parsed.password:
            raise ValueError("target_url must not embed credentials; use identities instead")
        if parsed.fragment:
            raise ValueError("target_url must not contain a fragment")
        return value.rstrip("/")

    @field_validator("identities")
    @classmethod
    def unique_identities(cls, value: list[IdentityPayload]) -> list[IdentityPayload]:
        names = [identity.name for identity in value]
        if len(names) != len(set(names)):
            raise ValueError("identity names must be unique within a campaign")
        return value


class RunOptions(BaseModel):
    """Optional overrides when re-running a stored campaign."""

    identities: list[IdentityPayload] = Field(default_factory=list, max_length=5)
    seed: int | None = Field(default=None, ge=0, le=2**32 - 1)
    max_requests: int | None = Field(default=None, ge=10, le=5000)

    model_config = ConfigDict(extra="forbid")


class EndpointOut(BaseModel):
    node_id: str
    operation_id: str
    method: str
    path: str
    execution_index: int
    auth_required: bool
    mutation_count: int
    request_count: int
    probed: bool


class CampaignSummary(BaseModel):
    id: str
    name: str
    target_url: str
    spec_name: str
    seed: int
    status: str
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None
    stats: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    findings_count: int = 0


class CampaignDetail(CampaignSummary):
    spec: dict[str, Any] = Field(default_factory=dict)
    endpoints: list[EndpointOut] = Field(default_factory=list)


class CampaignPage(BaseModel):
    items: list[CampaignSummary]
    total: int
    limit: int
    offset: int


class FindingOut(BaseModel):
    id: str
    campaign_id: str
    fingerprint: str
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
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    created_at: str


class FindingPage(BaseModel):
    items: list[FindingOut]
    total: int
    limit: int
    offset: int


class HealthOut(BaseModel):
    status: str
    database: str
    version: str
    schema_version: int


class RulesOut(BaseModel):
    rules: list[dict[str, Any]]


class IndexOut(BaseModel):
    service: str
    version: str
    documentation: str
    endpoints: dict[str, str]
