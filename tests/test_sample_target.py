"""The bundled target really exhibits the seeded bugs."""

from __future__ import annotations

import json

from conftest import PACKAGE_SPEC_PATH, SPEC_PATH


async def auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_health_and_authentication(target_client, tokens) -> None:
    health = await target_client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["items"] >= 5
    missing = await target_client.get("/me")
    assert missing.status_code == 401
    assert missing.json()["error"]["code"] == "missing_token"
    assert missing.headers["www-authenticate"] == "Bearer"
    bad = await target_client.post(
        "/auth/token", json={"username": "alice", "password": "wrong-password"}
    )
    assert bad.status_code == 401
    assert bad.json()["error"]["code"] == "invalid_credentials"
    me = await target_client.get("/me", headers=await auth_headers(tokens["alice"]))
    assert me.status_code == 200
    assert me.json()["username"] == "alice"


async def test_tampered_token_is_rejected(target_client, tokens) -> None:
    token = tokens["alice"]
    payload, _, signature = token.partition(".")
    tampered = f"{payload}.{'A' * len(signature)}"
    response = await target_client.get("/me", headers={"Authorization": f"Bearer {tampered}"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_token"


async def test_item_listing_is_owner_scoped(target_client, tokens) -> None:
    alice = await target_client.get("/items", headers=await auth_headers(tokens["alice"]))
    bob = await target_client.get("/items", headers=await auth_headers(tokens["bob"]))
    assert alice.status_code == 200 and bob.status_code == 200
    assert {item["owner"] for item in alice.json()} == {"alice"}
    assert {item["owner"] for item in bob.json()} == {"bob"}


async def test_seeded_bola_lets_bob_read_and_delete_alice_item(target_client, tokens) -> None:
    created = await target_client.post(
        "/items",
        json={"name": "alice private", "price": 42, "description": "owned by alice"},
        headers=await auth_headers(tokens["alice"]),
    )
    assert created.status_code == 201
    item_id = created.json()["id"]
    stolen = await target_client.get(
        f"/items/{item_id}", headers=await auth_headers(tokens["bob"])
    )
    assert stolen.status_code == 200
    assert stolen.json()["owner"] == "alice"
    deleted = await target_client.delete(
        f"/items/{item_id}", headers=await auth_headers(tokens["bob"])
    )
    assert deleted.status_code == 204
    gone = await target_client.get(
        f"/items/{item_id}", headers=await auth_headers(tokens["alice"])
    )
    assert gone.status_code == 404
    assert gone.json()["error"]["code"] == "item_not_found"


async def test_seeded_sqli_returns_other_users_rows(target_client, tokens) -> None:
    headers = await auth_headers(tokens["alice"])
    baseline = await target_client.get("/search", params={"q": "probe"}, headers=headers)
    assert baseline.status_code == 200
    assert baseline.json()["count"] == 0
    injected = await target_client.get(
        "/search", params={"q": "' OR '1'='1"}, headers=headers
    )
    assert injected.status_code == 200
    body = injected.json()
    assert body["count"] > baseline.json()["count"]
    assert {row["owner"] for row in body["results"]} == {"alice", "bob"}
    error = await target_client.get("/search", params={"q": "'"}, headers=headers)
    assert error.status_code == 500
    assert error.json()["error"]["code"] == "database_error"


async def test_seeded_ssti_evaluates_template_expression(target_client, tokens) -> None:
    headers = await auth_headers(tokens["alice"])
    rendered = await target_client.post(
        "/preview", json={"template": "{{7*7}}"}, headers=headers
    )
    assert rendered.status_code == 200
    assert rendered.json()["rendered"] == "49"
    literal = await target_client.post(
        "/preview", json={"template": "hello"}, headers=headers
    )
    assert literal.json()["rendered"] == "hello"


def test_bundled_specs_match_and_cover_live_app() -> None:
    root_spec = SPEC_PATH.read_text(encoding="utf-8")
    package_spec = PACKAGE_SPEC_PATH.read_text(encoding="utf-8")
    assert root_spec == package_spec
    document = json.loads(root_spec)
    from openapi_security_fuzzer.sample_target.app import app

    live = app.openapi()
    assert set(document["paths"]) == set(live["paths"])
    assert document["openapi"].startswith("3.")
    for path, item in document["paths"].items():
        methods = {method for method in item if method in ("get", "post", "put", "delete", "patch")}
        live_methods = {
            method for method in live["paths"][path] if method in ("get", "post", "put", "delete", "patch")
        }
        assert methods == live_methods
