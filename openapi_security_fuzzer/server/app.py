"""FastAPI campaign service.

The API validates OpenAPI documents, plans or executes scans, persists the
campaign, its operation coverage and its findings in SQLite, and exposes
paginated read models for the dashboard. Credentials supplied with a scan are
used in memory only and never written to the database.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC
from importlib import resources
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from ..config import APP_NAME, VERSION, Settings
from ..errors import FuzzerError, PersistenceError, SpecLoadError
from ..findings import RULES
from ..http import Identity
from ..logging_setup import configure_logging, get_logger
from ..mutators.engine import MutationEngine
from ..parser.openapi_graph import build_graph
from ..scanners.runner import ScanConfig, ScanRunner
from .db import Database
from .schemas import (
    SEVERITY_PATTERN,
    CampaignCreate,
    CampaignDetail,
    CampaignPage,
    EndpointOut,
    FindingPage,
    HealthOut,
    IdentityPayload,
    IndexOut,
    RulesOut,
    RunOptions,
)

logger = get_logger("server")


class ApiError(Exception):
    """Structured API failure rendered by the error handlers below."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details


def _identity_payloads(payloads: list[IdentityPayload]) -> list[Identity]:
    return [
        Identity(name=payload.name, headers={payload.header: payload.value})
        for payload in payloads
    ]


def _campaign_summary(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": record["id"],
        "name": record["name"],
        "target_url": record["target_url"],
        "spec_name": record["spec_name"],
        "seed": record["seed"],
        "status": record["status"],
        "created_at": record["created_at"],
        "started_at": record["started_at"],
        "finished_at": record["finished_at"],
        "stats": record["stats"],
        "error": record["error"],
        "findings_count": record["findings_count"],
    }


def _campaign_detail(db: Database, record: dict[str, Any]) -> dict[str, Any]:
    detail = _campaign_summary(record)
    detail["spec"] = record.get("spec", {})
    detail["endpoints"] = db.list_operations(record["id"])
    return detail


def create_app(
    settings: Settings | None = None,
    *,
    db_path: str | Path | None = None,
) -> FastAPI:
    base = settings or Settings.from_env()
    if db_path is not None:
        base = replace(base, db_path=Path(db_path))
    configure_logging(base.log_level)
    database = Database(base.db_path)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        database.migrate()
        logger.info(
            "database ready",
            extra={"path": str(base.db_path), "schema_version": database.schema_version()},
        )
        application.state.db = database
        application.state.settings = base
        yield

    app = FastAPI(
        title="OpenAPI Security Fuzzer API",
        version=VERSION,
        description=(
            "Create, execute and inspect stateful OpenAPI security fuzzing campaigns. "
            "Findings are persisted in SQLite and exposed as paginated read models."
        ),
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(base.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-Request-ID"],
    )

    @app.middleware("http")
    async def request_telemetry(request: Request, call_next: Any) -> Any:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
        request.state.request_id = request_id
        started = time.perf_counter()
        response = await call_next(request)
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        response.headers["X-Request-ID"] = request_id
        logger.info(
            "api request",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": duration_ms,
            },
        )
        return response

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
        payload: dict[str, Any] = {
            "error": {"code": exc.code, "message": exc.message},
            "request_id": getattr(request.state, "request_id", ""),
        }
        if exc.details is not None:
            payload["error"]["details"] = exc.details
        return JSONResponse(status_code=exc.status_code, content=payload)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "validation_error",
                    "message": "request validation failed",
                    "details": jsonable_encoder(exc.errors()),
                },
                "request_id": getattr(request.state, "request_id", ""),
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        codes = {404: "not_found", 405: "method_not_allowed", 409: "conflict"}
        message = exc.detail if isinstance(exc.detail, str) else "request failed"
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {"code": codes.get(exc.status_code, "http_error"), "message": message},
                "request_id": getattr(request.state, "request_id", ""),
            },
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(PersistenceError)
    async def persistence_handler(request: Request, exc: PersistenceError) -> JSONResponse:
        logger.error(
            "persistence failure",
            extra={"request_id": getattr(request.state, "request_id", "")},
        )
        return JSONResponse(
            status_code=500,
            content={
                "error": {"code": "persistence_error", "message": "database operation failed"},
                "request_id": getattr(request.state, "request_id", ""),
            },
        )

    @app.exception_handler(sqlite3.Error)
    async def sqlite_handler(request: Request, exc: sqlite3.Error) -> JSONResponse:
        logger.error(
            "sqlite failure",
            extra={
                "request_id": getattr(request.state, "request_id", ""),
                "error": type(exc).__name__,
            },
        )
        return JSONResponse(
            status_code=500,
            content={
                "error": {"code": "persistence_error", "message": "database operation failed"},
                "request_id": getattr(request.state, "request_id", ""),
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "unhandled request error",
            extra={"request_id": getattr(request.state, "request_id", ""), "path": request.url.path},
        )
        return JSONResponse(
            status_code=500,
            content={
                "error": {"code": "internal_error", "message": "internal server error"},
                "request_id": getattr(request.state, "request_id", ""),
            },
        )

    def get_database() -> Database:
        return app.state.db

    def require_campaign(campaign_id: str) -> dict[str, Any]:
        record = get_database().get_campaign(campaign_id)
        if record is None:
            raise ApiError(404, "campaign_not_found", f"campaign {campaign_id} not found")
        return record

    async def execute_campaign(
        record: dict[str, Any],
        identities: list[Identity],
        *,
        seed: int,
        max_requests: int,
    ) -> dict[str, Any]:
        if not database.claim_campaign(record["id"]):
            raise ApiError(
                409,
                "campaign_running",
                f"campaign {record['id']} is already running",
            )
        config = ScanConfig(
            spec=record["spec"],
            target_url=record["target_url"],
            identities=identities,
            seed=seed,
            max_requests=max_requests,
            spec_name=record["spec_name"],
            campaign_name=record["name"],
            campaign_id=record["id"],
        )
        try:
            result = await ScanRunner(config).run()
        except FuzzerError as exc:
            database.update_campaign(
                record["id"],
                status="failed",
                finished_at=result_timestamp(),
                error=exc.message,
            )
            raise ApiError(
                502,
                exc.code,
                "scan could not complete",
                details={"campaign_id": record["id"], "reason": exc.message},
            ) from exc
        except Exception as exc:
            logger.exception("scan crashed", extra={"campaign_id": record["id"]})
            database.update_campaign(
                record["id"],
                status="failed",
                finished_at=result_timestamp(),
                error=type(exc).__name__,
            )
            raise ApiError(
                502,
                "scan_failed",
                "scan could not complete",
                details={"campaign_id": record["id"]},
            ) from exc
        database.replace_operations(record["id"], result.endpoints)
        database.replace_findings(record["id"], result.findings)
        database.update_campaign(
            record["id"],
            status="completed",
            started_at=result.started_at,
            finished_at=result.finished_at,
            stats=result.stats,
            error=None,
        )
        updated = require_campaign(record["id"])
        return _campaign_detail(database, updated)

    @app.get("/", response_model=IndexOut)
    async def index() -> dict[str, Any]:
        return {
            "service": APP_NAME,
            "version": VERSION,
            "documentation": "/docs",
            "endpoints": {
                "health": "/healthz",
                "campaigns": "/campaigns",
                "stats": "/stats",
                "rules": "/rules",
                "sample_spec": "/sample-spec",
            },
        }

    @app.get("/healthz", response_model=HealthOut)
    async def health() -> dict[str, Any]:
        try:
            database.health()
        except (PersistenceError, sqlite3.Error) as exc:
            raise ApiError(503, "database_unavailable", "database health check failed") from exc
        return {
            "status": "ok",
            "database": "ok",
            "version": VERSION,
            "schema_version": database.schema_version(),
        }

    @app.get("/rules", response_model=RulesOut)
    async def rules() -> dict[str, Any]:
        return {
            "rules": [
                {
                    "id": rule.id,
                    "name": rule.name,
                    "severity": rule.severity,
                    "sarif_level": rule.sarif_level,
                    "cwe": rule.cwe,
                    "short_description": rule.short_description,
                    "remediation": rule.remediation,
                    "tags": list(rule.tags),
                }
                for rule in sorted(RULES.values(), key=lambda item: item.id)
            ]
        }

    @app.get("/sample-spec")
    async def sample_spec() -> JSONResponse:
        resource = resources.files("openapi_security_fuzzer.sample_target").joinpath("openapi.json")
        document = json.loads(resource.read_text(encoding="utf-8"))
        return JSONResponse(content=document)

    @app.post("/campaigns", status_code=201, response_model=CampaignDetail)
    async def create_campaign(payload: CampaignCreate) -> dict[str, Any]:
        serialized = json.dumps(payload.spec, separators=(",", ":"))
        if len(serialized) > 2_000_000:
            raise ApiError(413, "spec_too_large", "OpenAPI document exceeds the 2 MB limit")
        try:
            graph = build_graph(payload.spec)
        except SpecLoadError as exc:
            raise ApiError(400, "invalid_spec", exc.message, details={"source": "request"}) from exc
        campaign_id = uuid.uuid4().hex
        spec_name = payload.spec_name or graph.title
        record = database.create_campaign(
            campaign_id=campaign_id,
            name=payload.name,
            target_url=payload.target_url,
            spec_name=spec_name,
            spec=payload.spec,
            seed=payload.seed,
            status="pending",
        )
        engine = MutationEngine(seed=payload.seed)
        planned = [
            {
                "node_id": node_id,
                "operation_id": graph.operations[node_id].operation_id,
                "method": graph.operations[node_id].method,
                "path": graph.operations[node_id].path,
                "execution_index": index,
                "auth_required": graph.operations[node_id].auth_required,
                "mutation_count": len(engine.mutations_for_operation(graph.operations[node_id])),
                "request_count": 0,
                "probed": False,
            }
            for index, node_id in enumerate(graph.execution_order)
        ]
        database.replace_operations(campaign_id, planned)
        if payload.execute:
            identities = _identity_payloads(payload.identities)
            return await execute_campaign(
                record,
                identities,
                seed=payload.seed,
                max_requests=payload.max_requests,
            )
        return _campaign_detail(database, require_campaign(campaign_id))

    @app.get("/campaigns", response_model=CampaignPage)
    async def list_campaigns(
        limit: int = Query(default=20, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        items = database.list_campaigns(limit=limit, offset=offset)
        return {
            "items": [_campaign_summary(record) for record in items],
            "total": database.count_campaigns(),
            "limit": limit,
            "offset": offset,
        }

    @app.get("/campaigns/{campaign_id}", response_model=CampaignDetail)
    async def get_campaign(campaign_id: str) -> dict[str, Any]:
        return _campaign_detail(database, require_campaign(campaign_id))

    @app.get("/campaigns/{campaign_id}/endpoints", response_model=list[EndpointOut])
    async def get_endpoints(campaign_id: str) -> list[dict[str, Any]]:
        require_campaign(campaign_id)
        return database.list_operations(campaign_id)

    @app.get("/campaigns/{campaign_id}/findings", response_model=FindingPage)
    async def get_findings(
        campaign_id: str,
        severity: str | None = Query(default=None, pattern=SEVERITY_PATTERN),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        require_campaign(campaign_id)
        items = database.list_findings(
            campaign_id, severity=severity, limit=limit, offset=offset
        )
        return {
            "items": items,
            "total": database.count_findings(campaign_id, severity=severity),
            "limit": limit,
            "offset": offset,
        }

    @app.post("/campaigns/{campaign_id}/run", response_model=CampaignDetail)
    async def run_campaign(
        campaign_id: str,
        payload: RunOptions | None = None,
    ) -> dict[str, Any]:
        record = require_campaign(campaign_id)
        if record["status"] == "running":
            raise ApiError(409, "campaign_running", "campaign is already running")
        options = payload or RunOptions()
        identities = _identity_payloads(options.identities)
        return await execute_campaign(
            record,
            identities,
            seed=options.seed if options.seed is not None else record["seed"],
            max_requests=options.max_requests or 400,
        )

    @app.get("/findings/{finding_id}")
    async def get_finding(finding_id: str) -> dict[str, Any]:
        finding = database.get_finding(finding_id)
        if finding is None:
            raise ApiError(404, "finding_not_found", f"finding {finding_id} not found")
        return finding

    @app.get("/stats")
    async def stats() -> dict[str, Any]:
        return database.global_stats()

    return app


def result_timestamp() -> str:
    from datetime import datetime

    return datetime.now(UTC).isoformat()


app = create_app()


__all__ = ["ApiError", "app", "create_app"]
