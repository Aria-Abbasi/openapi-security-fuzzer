"""HTTP execution primitives with evidence capture and secret redaction."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

from .errors import RequestBudgetExceeded, TransportFailure
from .logging_setup import get_logger, redact_headers, redact_text

logger = get_logger("http")
_UNSET = object()
MAX_EVIDENCE_BODY = 12000


@dataclass(frozen=True)
class Identity:
    """An authenticated (or anonymous) caller."""

    name: str
    headers: Mapping[str, str] = field(default_factory=dict)
    authenticated: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "authenticated": self.authenticated,
            "header_names": sorted(self.headers.keys()),
        }


ANONYMOUS = Identity(name="anonymous", headers={}, authenticated=False)


@dataclass
class HttpRequest:
    method: str
    url: str
    headers: dict[str, str]
    body: Any = None

    def to_dict(self) -> dict[str, Any]:
        body = self.body
        if isinstance(body, str):
            body = redact_text(body)
        return {
            "method": self.method,
            "url": redact_text(self.url),
            "headers": redact_headers(self.headers),
            "body": body,
        }


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    text: str
    elapsed_ms: float

    def json(self) -> Any:
        try:
            return json.loads(self.text)
        except (ValueError, TypeError):
            return None

    def to_dict(self) -> dict[str, Any]:
        text = redact_text(self.text)
        if len(text) > MAX_EVIDENCE_BODY:
            text = text[:MAX_EVIDENCE_BODY] + "[evidence truncated]"
        return {
            "status": self.status,
            "headers": redact_headers(self.headers),
            "body": text,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass
class HttpExchange:
    identity: str
    request: HttpRequest
    response: HttpResponse

    def to_dict(self) -> dict[str, Any]:
        return {
            "identity": self.identity,
            "request": self.request.to_dict(),
            "response": self.response.to_dict(),
        }


def parse_identity_spec(spec: str) -> Identity:
    """Parse name=Header:Value into an Identity.

    The header value may itself contain a colon (JWT payloads, Basic
    credentials), so only the first colon is treated as the separator.
    """

    if "=" not in spec:
        raise ValueError(f"identity must be name=Header:Value, got {spec!r}")
    name, rest = spec.split("=", 1)
    name = name.strip()
    if not name:
        raise ValueError("identity name must not be empty")
    if ":" not in rest:
        raise ValueError(f"identity {name!r} is missing Header:Value")
    header, value = rest.split(":", 1)
    header = header.strip()
    value = value.strip()
    if not header or not value:
        raise ValueError(f"identity {name!r} has an empty header or value")
    return Identity(name=name, headers={header: value}, authenticated=True)


class HttpExecutor:
    """Async HTTP client wrapper that records every exchange for reporting."""

    def __init__(
        self,
        base_url: str,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 10.0,
        max_requests: int = 500,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_requests = max_requests
        self._request_count = 0
        self._exchanges: list[HttpExchange] = []
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        )

    @property
    def request_count(self) -> int:
        return self._request_count

    @property
    def exchanges(self) -> list[HttpExchange]:
        return list(self._exchanges)

    @property
    def budget_remaining(self) -> int:
        return max(0, self.max_requests - self._request_count)

    async def send(
        self,
        method: str,
        path: str,
        *,
        identity: Identity | None = None,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        json_body: Any = _UNSET,
        content: str | bytes | None = None,
    ) -> HttpExchange:
        if self._request_count >= self.max_requests:
            raise RequestBudgetExceeded(
                f"request budget of {self.max_requests} exhausted before {method.upper()} {path}"
            )
        merged_headers: dict[str, str] = {"accept": "application/json"}
        if identity is not None:
            merged_headers.update(identity.headers)
        if headers:
            merged_headers.update(headers)

        body: Any
        request_kwargs: dict[str, Any] = {"params": params, "headers": merged_headers}
        if json_body is not _UNSET:
            request_kwargs["json"] = json_body
            body = json_body
            merged_headers.setdefault("content-type", "application/json")
        elif content is not None:
            request_kwargs["content"] = content
            body = content.decode() if isinstance(content, bytes) else content
        else:
            body = None

        if not path.startswith("/"):
            path = "/" + path
        url = self.base_url + path
        try:
            request = self._client.build_request(method.upper(), url, **request_kwargs)
            started = time.perf_counter()
            response = await self._client.send(request)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
        except httpx.HTTPError as exc:
            logger.warning(
                "request failed",
                extra={"method": method.upper(), "path": path, "error": type(exc).__name__},
            )
            raise TransportFailure(f"{method.upper()} {path} failed: {exc}") from exc

        self._request_count += 1
        exchange = HttpExchange(
            identity=identity.name if identity is not None else ANONYMOUS.name,
            request=HttpRequest(
                method=method.upper(),
                url=str(request.url),
                headers=dict(request.headers),
                body=body,
            ),
            response=HttpResponse(
                status=response.status_code,
                headers=dict(response.headers),
                text=response.text,
                elapsed_ms=elapsed_ms,
            ),
        )
        self._exchanges.append(exchange)
        logger.debug(
            "http exchange",
            extra={
                "method": exchange.request.method,
                "url": redact_text(exchange.request.url),
                "status": exchange.response.status,
                "identity": exchange.identity,
                "elapsed_ms": round(elapsed_ms, 2),
            },
        )
        return exchange

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> HttpExecutor:
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.aclose()
