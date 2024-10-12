"""HTTP executor: identity parsing, redaction, budgets and transport failures."""

from __future__ import annotations

import httpx
import pytest

from openapi_security_fuzzer.errors import RequestBudgetExceeded, TransportFailure
from openapi_security_fuzzer.http import (
    HttpExecutor,
    HttpRequest,
    HttpResponse,
    Identity,
    parse_identity_spec,
)
from openapi_security_fuzzer.logging_setup import redact_headers, redact_text


def test_parse_identity_spec_preserves_colons() -> None:
    identity = parse_identity_spec("alice=Authorization:Bearer abc:def")
    assert identity.name == "alice"
    assert identity.headers["Authorization"] == "Bearer abc:def"
    with pytest.raises(ValueError):
        parse_identity_spec("alice")
    with pytest.raises(ValueError):
        parse_identity_spec("=Authorization:Bearer x")
    with pytest.raises(ValueError):
        parse_identity_spec("alice=Authorization")


def test_redaction_helpers() -> None:
    headers = redact_headers(
        {"Authorization": "Bearer secret", "X-Api-Key": "key", "Accept": "application/json"}
    )
    assert headers["Authorization"] == "[redacted]"
    assert headers["X-Api-Key"] == "[redacted]"
    assert headers["Accept"] == "application/json"
    assert "Bearer secret" not in redact_text("Authorization: Bearer secret")


async def test_executor_captures_and_redacts_exchange(sample_app, tokens) -> None:
    transport = httpx.ASGITransport(app=sample_app)
    identity = Identity("alice", {"Authorization": f"Bearer {tokens['alice']}"})
    executor = HttpExecutor("http://target", transport=transport, max_requests=5)
    try:
        exchange = await executor.send("GET", "/me", identity=identity)
    finally:
        await executor.aclose()
    assert exchange.response.status == 200
    assert exchange.response.json()["username"] == "alice"
    payload = exchange.to_dict()
    assert payload["request"]["headers"]["authorization"] == "[redacted]"
    assert "Bearer " not in json_text(payload)
    assert exchange.request.method == "GET"
    assert exchange.response.elapsed_ms >= 0


def json_text(payload) -> str:
    import json

    return json.dumps(payload)


async def test_executor_enforces_budget(sample_app) -> None:
    transport = httpx.ASGITransport(app=sample_app)
    executor = HttpExecutor("http://target", transport=transport, max_requests=1)
    try:
        await executor.send("GET", "/healthz")
        assert executor.budget_remaining == 0
        with pytest.raises(RequestBudgetExceeded):
            await executor.send("GET", "/healthz")
    finally:
        await executor.aclose()
    assert executor.request_count == 1


async def test_executor_wraps_transport_failures() -> None:
    executor = HttpExecutor("http://127.0.0.1:9", max_requests=2, timeout=0.5)
    try:
        with pytest.raises(TransportFailure):
            await executor.send("GET", "/healthz")
    finally:
        await executor.aclose()


def test_response_json_handles_invalid_bodies() -> None:
    response = HttpResponse(status=200, headers={}, text="not json", elapsed_ms=1.0)
    assert response.json() is None
    request = HttpRequest(method="GET", url="http://target/x", headers={})
    assert request.to_dict()["headers"] == {}
