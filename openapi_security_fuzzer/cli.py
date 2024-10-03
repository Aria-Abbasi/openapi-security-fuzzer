"""Typer command line interface."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import typer
from rich.console import Console
from rich.table import Table

from .config import FAIL_ON_LEVELS, VERSION, Settings
from .errors import FuzzerError
from .findings import SEVERITY_ORDER, Finding
from .http import Identity, parse_identity_spec
from .logging_setup import configure_logging
from .mutators.engine import MutationEngine
from .parser.loader import document_title, load_document
from .parser.openapi_graph import build_graph
from .reporters import (
    ReportContext,
    write_html,
    write_markdown,
    write_sarif,
)
from .scanners.runner import ScanConfig, ScanResult, ScanRunner
from .server.db import Database

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Stateful OpenAPI security fuzzing harness with BOLA replay and SARIF output.",
)
campaigns_app = typer.Typer(no_args_is_help=True, help="Inspect persisted campaigns.")
app.add_typer(campaigns_app, name="campaigns")
console = Console(highlight=False)
FORMATS = ("sarif", "html", "markdown")


def _settings() -> Settings:
    return Settings.from_env()


@app.callback()
def main() -> None:
    """Stateful OpenAPI security fuzzing harness."""

    configure_logging(_settings().log_level)


def _identities(auth: list[str], settings: Settings) -> list[Identity]:
    specs = list(auth)
    if not specs:
        specs = [value for value in (settings.auth_alice, settings.auth_bob) if value]
    identities: list[Identity] = []
    for spec in specs:
        try:
            identities.append(parse_identity_spec(spec))
        except ValueError as exc:
            raise typer.BadParameter(str(exc), param_hint="--auth") from exc
    return identities


def _fail_threshold(value: str) -> str:
    normalized = value.strip().lower()
    if normalized not in FAIL_ON_LEVELS:
        raise typer.BadParameter(
            f"fail-on must be one of {', '.join(FAIL_ON_LEVELS)}", param_hint="--fail-on"
        )
    return normalized


def _should_fail(findings: list[Finding], threshold: str) -> bool:
    if threshold == "none":
        return False
    limit = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[finding.severity] <= limit for finding in findings)


def _write_reports(
    result: ScanResult, output_dir: Path, formats: list[str]
) -> dict[str, Path]:
    for selected in formats:
        if selected not in FORMATS:
            raise typer.BadParameter(
                f"format must be one of {', '.join(FORMATS)}", param_hint="--format"
            )
    output_dir.mkdir(parents=True, exist_ok=True)
    context = ReportContext.from_scan_result(result)
    written: dict[str, Path] = {}
    if "sarif" in formats:
        written["sarif"] = write_sarif(context, output_dir / "sarif.json")
    if "html" in formats:
        written["html"] = write_html(context, output_dir / "report.html")
    if "markdown" in formats:
        written["markdown"] = write_markdown(context, output_dir / "summary.md")
    return written


def _persist(result: ScanResult, document: dict[str, Any], db_path: Path, seed: int) -> str:
    database = Database(db_path)
    database.migrate()
    database.create_campaign(
        campaign_id=result.campaign_id,
        name=result.campaign_name,
        target_url=result.target_url,
        spec_name=result.spec_name,
        spec=document,
        seed=seed,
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
    return result.campaign_id


def _print_summary(result: ScanResult, written: dict[str, Path], campaign_id: str | None) -> None:
    table = Table(title="Scan summary")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    for severity in ("critical", "high", "medium", "low", "info"):
        table.add_row(f"{severity} findings", str(result.stats["by_severity"].get(severity, 0)))
    table.add_row("requests", str(result.stats["requests"]))
    table.add_row("operations", str(result.stats["operations"]))
    table.add_row("graph edges", str(result.stats["edges"]))
    table.add_row("mutations planned", str(result.stats["mutations"]))
    table.add_row("coverage", f"{result.stats['coverage_percent']}%")
    table.add_row("truncated", "yes" if result.truncated else "no")
    console.print(table)
    if campaign_id:
        console.print(f"campaign: [bold]{campaign_id}[/bold]")
    for name, path in written.items():
        console.print(f"{name}: [cyan]{path}[/cyan]")


@app.command()
def version() -> None:
    """Print the installed version."""

    typer.echo(VERSION)


@app.command()
def graph(
    spec: Path | None = typer.Option(None, "--spec", "-s", help="OpenAPI JSON or YAML file."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write the graph JSON here."),
    as_table: bool = typer.Option(False, "--table", help="Render a table instead of JSON."),
) -> None:
    """Parse a specification and print the producer-consumer graph."""

    settings = _settings()
    spec_path = spec or Path(settings.spec_path)
    try:
        document = load_document(spec_path)
        graph_data = build_graph(document, base_url=settings.target_url)
    except FuzzerError as exc:
        console.print(f"[red]{exc.code}:[/red] {exc.message}")
        raise typer.Exit(code=2) from exc
    payload = graph_data.to_dict()
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        typer.echo(str(output))
        return
    if as_table:
        table = Table(title=f"{document_title(document)} dependency graph")
        table.add_column("#", justify="right")
        table.add_column("Operation")
        table.add_column("Auth")
        table.add_column("Producers")
        table.add_row("-", "execution order", "-", "-")
        for index, node_id in enumerate(graph_data.execution_order, 1):
            operation = graph_data.operations[node_id]
            producers = ", ".join(
                edge.source for edge in graph_data.incoming(node_id)
            ) or "-"
            table.add_row(str(index), node_id, "yes" if operation.auth_required else "no", producers)
        console.print(table)
        return
    typer.echo(json.dumps(payload, indent=2))


@app.command()
def scan(
    spec: Path | None = typer.Option(None, "--spec", "-s", help="OpenAPI JSON or YAML file."),
    target: str | None = typer.Option(None, "--target", "-t", help="Base URL of the API."),
    auth: list[str] = typer.Option(
        [],
        "--auth",
        "-a",
        help="Identity as name=Header:Value; repeat for multiple identities.",
    ),
    seed: int | None = typer.Option(None, "--seed", help="Deterministic mutation seed."),
    max_requests: int | None = typer.Option(None, "--max-requests", help="Request budget."),
    timeout: float | None = typer.Option(None, "--timeout", help="Per-request timeout in seconds."),
    max_mutations: int = typer.Option(16, "--max-mutations", help="Mutations per field."),
    output_dir: Path = typer.Option(Path("artifacts"), "--output-dir", "-o"),
    formats: list[str] = typer.Option(["sarif", "html", "markdown"], "--format", "-f"),
    db: Path | None = typer.Option(None, "--db", help="SQLite database path."),
    plan_only: bool = typer.Option(
        False, "--plan-only", help="Print the execution plan without sending requests."
    ),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="Exit non-zero at or above this severity."
    ),
    persist: bool = typer.Option(True, "--persist/--no-persist", help="Store the campaign in SQLite."),
) -> None:
    """Run a stateful security scan against a live API."""

    settings = _settings()
    spec_path = spec or Path(settings.spec_path)
    target_url = (target or settings.target_url).rstrip("/")
    if not target_url.startswith(("http://", "https://")):
        raise typer.BadParameter("target must start with http:// or https://", param_hint="--target")
    selected_seed = settings.seed if seed is None else seed
    budget = settings.max_requests if max_requests is None else max_requests
    request_timeout = settings.request_timeout if timeout is None else timeout
    threshold = _fail_threshold(fail_on or settings.fail_on)
    _validate_scan_bounds(
        seed=selected_seed,
        max_requests=budget,
        max_mutations=max_mutations,
        timeout=request_timeout,
    )
    identities = _identities(auth, settings)
    try:
        document = load_document(spec_path)
        graph_data = build_graph(document, base_url=target_url)
    except FuzzerError as exc:
        console.print(f"[red]{exc.code}:[/red] {exc.message}")
        raise typer.Exit(code=2) from exc
    engine = MutationEngine(seed=selected_seed, max_per_field=max_mutations)
    if plan_only:
        mutations = engine.mutations_for_graph(graph_data)
        payload = {
            "target": target_url,
            "spec": str(spec_path),
            "seed": selected_seed,
            "operations": len(graph_data.operations),
            "edges": len(graph_data.edges),
            "execution_order": list(graph_data.execution_order),
            "planned_mutations": len(mutations),
            "mutations_by_location": _count_by(mutations, "location"),
            "mutations_by_category": _count_by(mutations, "category"),
            "sample_mutations": [mutation.to_dict() for mutation in mutations[:5]],
        }
        typer.echo(json.dumps(payload, indent=2))
        return
    config = ScanConfig(
        spec=document,
        target_url=target_url,
        identities=identities,
        seed=selected_seed,
        max_requests=budget,
        timeout=request_timeout,
        max_mutations_per_field=max_mutations,
        spec_name=spec_path.name,
        campaign_name=f"{graph_data.title} scan",
    )
    try:
        result = asyncio.run(ScanRunner(config).run())
    except FuzzerError as exc:
        console.print(f"[red]{exc.code}:[/red] {exc.message}")
        raise typer.Exit(code=2) from exc
    written = _write_reports(result, output_dir, list(formats))
    campaign_id: str | None = None
    if persist:
        database_path = db or settings.db_path
        campaign_id = _persist(result, document, database_path, selected_seed)
    _print_summary(result, written, campaign_id)
    if result.errors:
        console.print(f"[yellow]{len(result.errors)} scan notices[/yellow] (see report evidence)")
    if _should_fail(result.findings, threshold):
        raise typer.Exit(code=1)


def _validate_scan_bounds(
    *, seed: int, max_requests: int, max_mutations: int, timeout: float
) -> None:
    problems: list[str] = []
    if seed < 0:
        problems.append("--seed must be zero or greater")
    if max_requests < 1:
        problems.append("--max-requests must be at least 1")
    if max_mutations < 1:
        problems.append("--max-mutations must be at least 1")
    if timeout <= 0:
        problems.append("--timeout must be greater than zero")
    if problems:
        console.print(f"[red]configuration_error:[/red] {'; '.join(problems)}")
        raise typer.Exit(code=2)


def _count_by(mutations: list[Any], attribute: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for mutation in mutations:
        value = str(getattr(mutation, attribute))
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


@app.command()
def report(
    campaign_id: str = typer.Option(..., "--campaign-id", "-c", help="Persisted campaign id."),
    db: Path | None = typer.Option(None, "--db", help="SQLite database path."),
    output_dir: Path = typer.Option(Path("artifacts"), "--output-dir", "-o"),
    formats: list[str] = typer.Option(["sarif", "html", "markdown"], "--format", "-f"),
) -> None:
    """Regenerate reports from a persisted campaign."""

    settings = _settings()
    database = Database(db or settings.db_path)
    database.migrate()
    record = database.get_campaign(campaign_id)
    if record is None:
        console.print(f"[red]campaign_not_found:[/red] {campaign_id}")
        raise typer.Exit(code=2)
    findings = [
        Finding.from_dict(item)
        for item in database.list_findings(campaign_id, limit=1000, offset=0)
    ]
    endpoints = database.list_operations(campaign_id)
    context = ReportContext.from_records(record, findings, endpoints)
    output_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for selected in formats:
        if selected == "sarif":
            written["sarif"] = write_sarif(context, output_dir / "sarif.json")
        elif selected == "html":
            written["html"] = write_html(context, output_dir / "report.html")
        elif selected == "markdown":
            written["markdown"] = write_markdown(context, output_dir / "summary.md")
        else:
            raise typer.BadParameter(f"unknown format {selected}", param_hint="--format")
    for name, path in written.items():
        console.print(f"{name}: [cyan]{path}[/cyan]")


@campaigns_app.command("list")
def campaigns_list(
    db: Path | None = typer.Option(None, "--db", help="SQLite database path."),
    limit: int = typer.Option(20, "--limit", help="Maximum campaigns to list."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON instead of a table."),
) -> None:
    """List persisted campaigns."""

    settings = _settings()
    database = Database(db or settings.db_path)
    database.migrate()
    records = database.list_campaigns(limit=limit, offset=0)
    if as_json:
        typer.echo(json.dumps(records, indent=2))
        return
    table = Table(title="Campaigns")
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Status")
    table.add_column("Findings", justify="right")
    table.add_column("Target")
    for record in records:
        table.add_row(
            record["id"],
            record["name"],
            record["status"],
            str(record["findings_count"]),
            record["target_url"],
        )
    console.print(table)


@campaigns_app.command("show")
def campaigns_show(
    campaign_id: str = typer.Argument(..., help="Campaign id."),
    db: Path | None = typer.Option(None, "--db", help="SQLite database path."),
) -> None:
    """Show one persisted campaign with its endpoints and findings."""

    settings = _settings()
    database = Database(db or settings.db_path)
    database.migrate()
    record = database.get_campaign(campaign_id)
    if record is None:
        console.print(f"[red]campaign_not_found:[/red] {campaign_id}")
        raise typer.Exit(code=2)
    payload = {
        "campaign": record,
        "endpoints": database.list_operations(campaign_id),
        "findings": database.list_findings(campaign_id, limit=200, offset=0),
    }
    typer.echo(json.dumps(payload, indent=2))


@app.command()
def serve(
    host: str | None = typer.Option(None, "--host", help="Bind address."),
    port: int | None = typer.Option(None, "--port", help="Bind port."),
    reload: bool = typer.Option(False, "--reload", help="Enable uvicorn autoreload."),
) -> None:
    """Start the campaign API and dashboard backend."""

    import uvicorn

    settings = _settings()
    uvicorn.run(
        "openapi_security_fuzzer.server.app:app",
        host=host or settings.host,
        port=port or settings.port,
        reload=reload,
        log_level=settings.log_level,
    )


@app.command()
def target(
    host: str | None = typer.Option(None, "--host", help="Bind address."),
    port: int | None = typer.Option(None, "--port", help="Bind port."),
) -> None:
    """Start the bundled intentionally vulnerable demo target."""

    import uvicorn

    settings = _settings()
    parsed = urlsplit(settings.sample_target_url)
    resolved_host = host or parsed.hostname or "127.0.0.1"
    resolved_port = port or parsed.port or 8081
    console.print(f"sample target: [cyan]http://{resolved_host}:{resolved_port}[/cyan]")
    uvicorn.run(
        "openapi_security_fuzzer.sample_target.app:app",
        host=resolved_host,
        port=resolved_port,
        log_level="warning",
    )


__all__ = ["app", "campaigns_app", "console"]


if __name__ == "__main__":
    app()
