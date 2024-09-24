"""Typed errors shared across the fuzzer.

Every error carries a stable machine-readable code so the CLI and the API can
return structured failures instead of raw tracebacks.
"""

from __future__ import annotations


class FuzzerError(Exception):
    """Base class for all expected fuzzer failures."""

    code = "fuzzer_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


class SpecLoadError(FuzzerError):
    """The OpenAPI document could not be loaded or is not OpenAPI 3.x."""

    code = "invalid_spec"


class RefResolutionError(SpecLoadError):
    """A local reference could not be resolved."""

    code = "unresolved_ref"


class ExternalRefError(RefResolutionError):
    """A non-local reference was found; only local references are supported."""

    code = "external_ref"


class RequestBudgetExceeded(FuzzerError):
    """The configured per-scan request budget has been exhausted."""

    code = "request_budget_exceeded"


class TransportFailure(FuzzerError):
    """The HTTP request could not be completed."""

    code = "transport_failure"


class PersistenceError(FuzzerError):
    """A database operation failed."""

    code = "persistence_error"
