"""Report writers: SARIF 2.1.0, self-contained HTML and Markdown."""

from __future__ import annotations

from .base import ReportContext
from .html import render_html, write_html
from .markdown import render_markdown, write_markdown
from .sarif import build_sarif, validate_sarif, write_sarif

__all__ = [
    "ReportContext",
    "build_sarif",
    "render_html",
    "render_markdown",
    "validate_sarif",
    "write_html",
    "write_markdown",
    "write_sarif",
]
