"""Stateful OpenAPI security fuzzing harness.

The package exposes the OpenAPI graph builder, the deterministic mutation
engine, the BOLA/injection scanners, report writers, the SQLite-backed API and
an intentionally vulnerable demo target used by the integration tests.
"""

from __future__ import annotations

__version__ = "1.0.0"
__all__ = ["__version__"]
