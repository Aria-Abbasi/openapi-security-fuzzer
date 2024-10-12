"""Campaign API: validation, persistence, pagination and structured errors."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from openapi_security_fuzzer.findings import make_finding
from openapi_security_fuzzer.server.app import create_app
from openapi_security_fuzzer.server.db import Database

EMPTY_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "empty api", "version": "1.0.0"},
    "paths": {},
}

PING_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "ping api", "version": "1.0.0"},
    "paths": {
        "/ping": {
            "get": {
                "operationId": "ping",
                "responses": {
                    "200": {
                        "description": "pong",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"ok": {"type": "boolean"}},
                                }
                            }
                        },
                    }
                },
            }
        }
    },
}


@pytest.fixture
def api(tmp_path: Path):
    application = create_app(db_path=tmp_path / "api.db")
    with TestClient(application) as client:
        yield client, application


def create_campaign(client: TestClient, spec: dict, *, execute: bool = False, name: str = "smoke api"):
    return client.post(
        "/campaigns",
        json={
            "name": name,
            "target_url": "http://127.0.0.1:9",
            "spec": spec,
            "execute": execute,
        },
    )


def test_index_and_health(api) -> None:
    client, _ = api
    index = client.get("/")
    assert index.status_code == 200
    assert index.json()["service"] == "openapi-security-fuzzer"
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["database"] == "ok"
    assert health.json()["schema_version"] == 1
    assert health.headers["x-request-id"]


def test_rules_and_sample_spec(api) -> None:
    client, _ = api
    rules = client.get("/rules").json()["rules"]
    assert {rule["id"] for rule in rules} >= {"bola-idor", "sqli-boolean", "ssti-template"}
    sample = client.get("/sample-spec")
    assert sample.status_code == 200
    assert "/items/{item_id}" in sample.json()["paths"]


def test_campaign_creation_persists_planned_endpoints(api) -> None:
    client, _ = api
    response = create_campaign(client, PING_SPEC)
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["status"] == "pending"
    assert payload["spec_name"] == "ping api"
    assert payload["findings_count"] == 0
    assert len(payload["endpoints"]) == 1
    endpoint = payload["endpoints"][0]
    assert endpoint["method"] == "GET"
    assert endpoint["path"] == "/ping"
    assert endpoint["probed"] is False
    assert endpoint["execution_index"] == 0
    assert client.get(f"/campaigns/{payload['id']}").json()["id"] == payload["id"]


def test_campaign_execute_runs_without_network(api) -> None:
    client, _ = api
    response = create_campaign(client, EMPTY_SPEC, execute=True, name="empty scan")
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["status"] == "completed"
    assert payload["stats"]["requests"] == 0
    assert payload["stats"]["operations"] == 0
    assert payload["findings_count"] == 0
    assert payload["started_at"] and payload["finished_at"]


def test_campaign_run_endpoint_reruns_stored_spec(api) -> None:
    client, _ = api
    created = create_campaign(client, EMPTY_SPEC, execute=False, name="rerun me").json()
    rerun = client.post(f"/campaigns/{created['id']}/run", json={})
    assert rerun.status_code == 200, rerun.text
    assert rerun.json()["status"] == "completed"
    assert rerun.json()["stats"]["requests"] == 0


def test_run_rejects_a_campaign_already_running(api) -> None:
    client, application = api
    campaign = create_campaign(client, EMPTY_SPEC).json()
    assert application.state.db.claim_campaign(campaign["id"]) is True
    rerun = client.post(f"/campaigns/{campaign['id']}/run", json={})
    assert rerun.status_code == 409
    assert rerun.json()["error"]["code"] == "campaign_running"


def test_campaign_list_pagination_and_order(api) -> None:
    client, _ = api
    for index in range(3):
        assert create_campaign(client, EMPTY_SPEC, name=f"campaign {index}").status_code == 201
    page = client.get("/campaigns", params={"limit": 2, "offset": 0}).json()
    assert page["total"] == 3
    assert len(page["items"]) == 2
    second = client.get("/campaigns", params={"limit": 2, "offset": 2}).json()
    assert len(second["items"]) == 1
    assert {item["name"] for item in page["items"] + second["items"]} == {
        "campaign 0",
        "campaign 1",
        "campaign 2",
    }


def test_findings_pagination_filters_and_detail(api) -> None:
    client, application = api
    campaign = create_campaign(client, PING_SPEC).json()
    database: Database = application.state.db
    database.add_findings(
        campaign["id"],
        [
            make_finding(
                "bola-idor",
                method="GET",
                path="/items/{item_id}",
                parameter="item_id",
                description="bob read alice's item",
            ),
            make_finding(
                "ssti-template",
                method="POST",
                path="/preview",
                parameter="template",
                description="template evaluated",
                confidence="medium",
                severity="high",
            ),
            make_finding(
                "sqli-boolean",
                method="GET",
                path="/search",
                parameter="q",
                description="result set expanded",
            ),
        ],
    )
    listing = client.get(f"/campaigns/{campaign['id']}/findings").json()
    assert listing["total"] == 3
    assert len(listing["items"]) == 3
    filtered = client.get(
        f"/campaigns/{campaign['id']}/findings", params={"severity": "high", "limit": 1}
    ).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["rule_id"] == "ssti-template"
    paged = client.get(
        f"/campaigns/{campaign['id']}/findings", params={"limit": 1, "offset": 2}
    ).json()
    assert paged["total"] == 3
    assert len(paged["items"]) == 1
    detail = client.get(f"/findings/{filtered['items'][0]['id']}")
    assert detail.status_code == 200
    assert detail.json()["severity"] == "high"
    assert client.get("/findings/does-not-exist").status_code == 404


def test_stats_aggregates_persisted_findings(api) -> None:
    client, application = api
    campaign = create_campaign(client, PING_SPEC).json()
    application.state.db.add_findings(
        campaign["id"],
        [
            make_finding(
                "bola-idor",
                method="GET",
                path="/items/{item_id}",
                description="bola",
            )
        ],
    )
    stats = client.get("/stats").json()
    assert stats["campaigns"] == 1
    assert stats["findings"] == 1
    assert stats["by_severity"]["critical"] == 1
    assert stats["by_rule"]["bola-idor"] == 1
    assert stats["schema_version"] == 1


def test_not_found_errors_are_structured(api) -> None:
    client, _ = api
    for path in ("/campaigns/missing", "/campaigns/missing/findings", "/findings/missing", "/nope"):
        response = client.get(path)
        assert response.status_code == 404
        body = response.json()
        assert body["error"]["code"] in {"campaign_not_found", "finding_not_found", "not_found"}
        assert body["error"]["message"]
        assert body["request_id"]


def test_validation_errors_are_structured(api) -> None:
    client, _ = api
    bad_url = client.post(
        "/campaigns",
        json={"name": "bad", "target_url": "ftp://example.com", "spec": EMPTY_SPEC},
    )
    assert bad_url.status_code == 422
    assert bad_url.json()["error"]["code"] == "validation_error"
    duplicate = client.post(
        "/campaigns",
        json={
            "name": "dupes",
            "target_url": "http://example.com",
            "spec": EMPTY_SPEC,
            "identities": [
                {"name": "alice", "header": "Authorization", "value": "Bearer a"},
                {"name": "alice", "header": "Authorization", "value": "Bearer b"},
            ],
        },
    )
    assert duplicate.status_code == 422
    extra = client.post(
        "/campaigns",
        json={
            "name": "extra",
            "target_url": "http://example.com",
            "spec": EMPTY_SPEC,
            "unexpected": True,
        },
    )
    assert extra.status_code == 422
    credentials_in_url = client.post(
        "/campaigns",
        json={
            "name": "creds",
            "target_url": "http://user:password@example.com",
            "spec": EMPTY_SPEC,
        },
    )
    assert credentials_in_url.status_code == 422


def test_invalid_spec_returns_400(api) -> None:
    client, _ = api
    response = create_campaign(client, {"swagger": "2.0", "info": {}, "paths": {}})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_spec"


def test_migrations_are_idempotent(tmp_path: Path) -> None:
    database = Database(tmp_path / "idempotent.db")
    assert database.migrate() == 1
    assert database.migrate() == 1
    assert database.health() is True
    with pytest.raises(ValueError):
        Database(":memory:")


def test_campaign_json_is_independent_of_request_mutation(api) -> None:
    client, _ = api
    spec = copy.deepcopy(PING_SPEC)
    response = create_campaign(client, spec)
    assert response.status_code == 201
    spec["paths"].clear()
    stored = client.get(f"/campaigns/{response.json()['id']}").json()
    assert "/ping" in stored["spec"]["paths"]
