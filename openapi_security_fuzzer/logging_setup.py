"""Structured JSON logging with secret redaction.

Log records are emitted as one JSON object per line so they can be shipped to
any collector. Headers that carry credentials are never logged verbatim.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, TextIO

REDACTED = "[redacted]"
SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
    }
)
_RESERVED = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "message",
        "module",
        "msecs",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


def redact_headers(headers: Mapping[str, Any]) -> dict[str, str]:
    """Return headers with credential-bearing values replaced."""

    redacted: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() in SENSITIVE_HEADERS:
            redacted[key] = REDACTED
        else:
            redacted[key] = str(value)
    return redacted


def redact_text(text: str) -> str:
    """Redact obvious bearer tokens embedded in free-form text."""

    if "Bearer " not in text:
        return text
    marker = "Bearer "
    output: list[str] = []
    cursor = 0
    while True:
        index = text.find(marker, cursor)
        if index == -1:
            output.append(text[cursor:])
            break
        end = index + len(marker)
        stop = end
        while stop < len(text) and not text[stop].isspace() and text[stop] not in '",}':
            stop += 1
        output.append(text[cursor:end])
        output.append(REDACTED)
        cursor = stop
    return "".join(output)


class JsonFormatter(logging.Formatter):
    """Render a log record as a single-line JSON document."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        for key, value in record.__dict__.items():
            if key in _RESERVED or key.startswith("_"):
                continue
            if isinstance(value, str):
                payload[key] = redact_text(value)
            elif isinstance(value, (int, float, bool)) or value is None:
                payload[key] = value
            else:
                payload[key] = redact_text(str(value))
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_logging(level: str = "info", stream: TextIO | None = None) -> logging.Logger:
    """Configure the root logger once and return the application logger."""

    numeric = getattr(logging, level.upper(), None)
    if not isinstance(numeric, int):
        raise ValueError(f"unknown log level: {level}")

    root = logging.getLogger()
    root.setLevel(numeric)
    handler_name = "osf-json-handler"
    for handler in list(root.handlers):
        if getattr(handler, "name", "") == handler_name:
            root.removeHandler(handler)
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.name = handler_name
    handler.setFormatter(JsonFormatter())
    root.addHandler(handler)

    for noisy in ("httpx", "httpcore", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(max(numeric, logging.WARNING))

    return logging.getLogger("openapi_security_fuzzer")


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"openapi_security_fuzzer.{name}")
