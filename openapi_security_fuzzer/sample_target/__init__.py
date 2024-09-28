"""Bundled intentionally vulnerable FastAPI target used by integration tests.

The target is intentionally insecure: object-level authorization is missing on
the item detail routes, the search endpoint concatenates user input into SQL,
and the preview endpoint renders user-controlled Jinja2 templates. It exists
only to demonstrate that the scanners detect real bugs.
"""
