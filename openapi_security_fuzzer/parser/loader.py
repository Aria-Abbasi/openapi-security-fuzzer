"""OpenAPI 3.0/3.1 document loading for JSON and YAML sources."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import yaml

from ..errors import SpecLoadError

SUPPORTED_PREFIXES = ("3.0", "3.1")
_MAX_INLINE_LENGTH = 4096


def _load_text(text: str, source_name: str) -> dict[str, Any]:
    stripped = text.strip()
    if not stripped:
        raise SpecLoadError(f"OpenAPI document {source_name} is empty")
    document: Any
    try:
        document = json.loads(stripped)
    except json.JSONDecodeError:
        try:
            document = yaml.safe_load(stripped)
        except yaml.YAMLError as exc:
            raise SpecLoadError(f"{source_name} is neither valid JSON nor YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise SpecLoadError(f"{source_name} must decode to a mapping, got {type(document).__name__}")
    return document


def load_document(source: dict[str, Any] | str | Path) -> dict[str, Any]:
    """Load and validate an OpenAPI 3.x document from a dict, path or text."""

    if isinstance(source, dict):
        document = copy.deepcopy(source)
        source_name = "<mapping>"
    elif isinstance(source, Path):
        if not source.is_file():
            raise SpecLoadError(f"OpenAPI document not found: {source}")
        document = _load_text(source.read_text(encoding="utf-8"), str(source))
        source_name = str(source)
    elif isinstance(source, str):
        path: Path | None = None
        if "\n" not in source and len(source) < _MAX_INLINE_LENGTH:
            try:
                possible = Path(source)
                if possible.is_file():
                    path = possible
            except OSError:
                path = None
        if path is not None:
            document = _load_text(path.read_text(encoding="utf-8"), str(path))
            source_name = str(path)
        else:
            document = _load_text(source, "<inline>")
            source_name = "<inline>"
    else:
        raise SpecLoadError(f"unsupported document source: {type(source).__name__}")

    version = document.get("openapi")
    if not isinstance(version, str):
        if "swagger" in document:
            raise SpecLoadError(
                f"{source_name} is Swagger {document.get('swagger')}; OpenAPI 3.0 or 3.1 is required"
            )
        raise SpecLoadError(f"{source_name} is missing the openapi version field")
    if not version.startswith(SUPPORTED_PREFIXES):
        raise SpecLoadError(f"{source_name} declares unsupported OpenAPI version {version}")
    if not isinstance(document.get("paths", {}), dict):
        raise SpecLoadError(f"{source_name} has a non-object paths field")
    return document


def document_title(document: dict[str, Any]) -> str:
    info = document.get("info") or {}
    title = info.get("title") if isinstance(info, dict) else None
    return str(title) if title else "untitled-api"


def document_version(document: dict[str, Any]) -> str:
    info = document.get("info") or {}
    version = info.get("version") if isinstance(info, dict) else None
    return str(version) if version else "0.0.0"
