"""CLI commands: graph, plan-only scan, campaign inspection and reports."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from openapi_security_fuzzer.cli import app
from openapi_security_fuzzer.findings import make_finding
from openapi_security_fuzzer.reporters import validate_sarif
from openapi_security_fuzzer.server.db import Database

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]
SPEC_PATH = ROOT / "sample_target" / "openapi.json"

EMPTY_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "cli api", "version": "1.0.0"},
    "paths": {},
}


def seeded_database(tmp_path: Path) -> tuple[Path, str]:
    path = tmp_path / "cli.db"
    database = Database(path)
    database.migrate()
    record = database.create_campaign(
        campaign_id="cli-campaign",
        name="CLI campaign",
        target_url="http://127.0.0.1:9",
        spec_name="cli api",
        spec=EMPTY_SPEC,
        seed=1337,
        status="completed",
    )
    database.update_campaign(
        record["id"],
        stats={"requests": 4, "findings": 1, "by_severity": {"critical": 1}},
    )
    database.add_findings(
        record["id"],
        [
            make_finding(
                "bola-idor",
                method="GET",
                path="/items/{item_id}",
                parameter="item_id",
                description="object-level authorization bypass",
            )
        ],
    )
    return path, record["id"]


def test_version_command() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == "1.0.0"


def test_graph_command_emits_json() -> None:
    result = runner.invoke(app, ["graph", "--spec", str(SPEC_PATH)])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["stats"]["operations"] == 10
    assert payload["stats"]["edges"] == 3
    assert {edge["target"] for edge in payload["edges"]} == {
        "GET /items/{item_id}",
        "PUT /items/{item_id}",
        "DELETE /items/{item_id}",
    }
    assert payload["execution_order"].index("POST /items") < payload["execution_order"].index(
        "GET /items/{item_id}"
    )


def test_graph_command_table_and_output_file(tmp_path: Path) -> None:
    table = runner.invoke(app, ["graph", "--spec", str(SPEC_PATH), "--table"])
    assert table.exit_code == 0
    assert "POST /items" in table.stdout
    destination = tmp_path / "graph.json"
    written = runner.invoke(app, ["graph", "--spec", str(SPEC_PATH), "--output", str(destination)])
    assert written.exit_code == 0
    assert json.loads(destination.read_text(encoding="utf-8"))["stats"]["edges"] == 3


def test_scan_plan_only_is_offline_and_deterministic() -> None:
    first = runner.invoke(
        app,
        ["scan", "--spec", str(SPEC_PATH), "--target", "http://127.0.0.1:9", "--plan-only"],
    )
    assert first.exit_code == 0, first.output
    payload = json.loads(first.stdout)
    assert payload["operations"] == 10
    assert payload["planned_mutations"] > 0
    assert payload["mutations_by_location"]["body"] > 0
    assert payload["mutations_by_location"]["query"] > 0
    assert payload["mutations_by_location"]["path"] > 0
    assert payload["sample_mutations"]
    second = runner.invoke(
        app,
        ["scan", "--spec", str(SPEC_PATH), "--target", "http://127.0.0.1:9", "--plan-only", "--seed", "7"],
    )
    assert json.loads(second.stdout)["planned_mutations"] > 0


def test_scan_rejects_invalid_bounds() -> None:
    result = runner.invoke(
        app,
        [
            "scan",
            "--spec",
            str(SPEC_PATH),
            "--target",
            "http://127.0.0.1:9",
            "--plan-only",
            "--max-mutations",
            "0",
        ],
    )
    assert result.exit_code == 2
    assert "configuration_error" in result.output


def test_graph_command_rejects_missing_spec(tmp_path: Path) -> None:
    result = runner.invoke(app, ["graph", "--spec", str(tmp_path / "absent.json")])
    assert result.exit_code == 2
    assert "invalid_spec" in result.output


def test_campaign_list_and_show(tmp_path: Path) -> None:
    path, campaign_id = seeded_database(tmp_path)
    listing = runner.invoke(app, ["campaigns", "list", "--db", str(path), "--json"])
    assert listing.exit_code == 0, listing.output
    payload = json.loads(listing.stdout)
    assert len(payload) == 1
    assert payload[0]["id"] == campaign_id
    assert payload[0]["findings_count"] == 1
    show = runner.invoke(app, ["campaigns", "show", campaign_id, "--db", str(path)])
    assert show.exit_code == 0, show.output
    detail = json.loads(show.stdout)
    assert detail["campaign"]["name"] == "CLI campaign"
    assert detail["findings"][0]["rule_id"] == "bola-idor"


def test_report_command_regenerates_sarif(tmp_path: Path) -> None:
    path, campaign_id = seeded_database(tmp_path)
    output = tmp_path / "reports"
    result = runner.invoke(
        app,
        ["report", "--campaign-id", campaign_id, "--db", str(path), "--output-dir", str(output)],
    )
    assert result.exit_code == 0, result.output
    sarif_path = output / "sarif.json"
    assert sarif_path.is_file()
    document = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert validate_sarif(document) == []
    assert document["runs"][0]["results"][0]["ruleId"] == "bola-idor"
    assert (output / "report.html").is_file()
    assert (output / "summary.md").is_file()


def test_missing_campaign_exits_two(tmp_path: Path) -> None:
    path, _ = seeded_database(tmp_path)
    result = runner.invoke(app, ["campaigns", "show", "absent", "--db", str(path)])
    assert result.exit_code == 2
    assert "campaign_not_found" in result.output
