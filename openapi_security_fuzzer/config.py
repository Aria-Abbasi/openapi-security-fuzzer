"""Environment-backed configuration.

Only environment variables documented in .env.example are read here. The
application never parses .env files itself; operators export the values or use
their process manager of choice.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "openapi-security-fuzzer"
VERSION = "1.0.0"
FAIL_ON_LEVELS = ("none", "low", "medium", "high", "critical")


def _env_str(name: str, default: str) -> str:
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value


def _env_optional(name: str) -> str | None:
    value = os.environ.get(name)
    if value is None or value == "":
        return None
    return value


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}, got {value}")
    return value


def _env_float(name: str, default: float, *, minimum: float, maximum: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}, got {value}")
    return value


def _env_list(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _env_choice(name: str, default: str, choices: tuple[str, ...]) -> str:
    raw = _env_str(name, default).strip().lower()
    if raw not in choices:
        raise ValueError(f"{name} must be one of {', '.join(choices)}, got {raw!r}")
    return raw


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings resolved from the environment."""

    db_path: Path
    host: str
    port: int
    log_level: str
    target_url: str
    spec_path: str
    seed: int
    max_requests: int
    request_timeout: float
    auth_alice: str | None
    auth_bob: str | None
    cors_origins: tuple[str, ...]
    sample_target_url: str
    fail_on: str
    sample_secret: str
    sample_db: Path

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            db_path=Path(_env_str("OSF_DB_PATH", "osf.db")),
            host=_env_str("OSF_HOST", "127.0.0.1"),
            port=_env_int("OSF_PORT", 8000, minimum=1, maximum=65535),
            log_level=_env_choice(
                "OSF_LOG_LEVEL", "info", ("debug", "info", "warning", "error", "critical")
            ),
            target_url=_env_str("OSF_TARGET_URL", "http://127.0.0.1:8081"),
            spec_path=_env_str("OSF_SPEC_PATH", "sample_target/openapi.json"),
            seed=_env_int("OSF_SEED", 1337, minimum=0, maximum=2**32 - 1),
            max_requests=_env_int("OSF_MAX_REQUESTS", 500, minimum=1, maximum=100000),
            request_timeout=_env_float("OSF_REQUEST_TIMEOUT", 10.0, minimum=0.1, maximum=120.0),
            auth_alice=_env_optional("OSF_AUTH_ALICE"),
            auth_bob=_env_optional("OSF_AUTH_BOB"),
            cors_origins=_env_list(
                "OSF_CORS_ORIGINS",
                ("http://127.0.0.1:5173", "http://localhost:5173"),
            ),
            sample_target_url=_env_str("OSF_SAMPLE_TARGET_URL", "http://127.0.0.1:8081"),
            fail_on=_env_choice("OSF_FAIL_ON", "none", FAIL_ON_LEVELS),
            sample_secret=_env_str("OSF_SAMPLE_SECRET", "local-demo-secret-change-me"),
            sample_db=Path(_env_str("OSF_SAMPLE_DB", "sample_target.db")),
        )
