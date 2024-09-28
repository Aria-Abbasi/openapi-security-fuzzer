"""Local JSON Reference resolution with chained and circular reference guards."""

from __future__ import annotations

import copy
from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote

from ..errors import ExternalRefError, RefResolutionError

CIRCULAR_KEY = "$circular"
MAX_REF_DEPTH = 64


class RefResolver:
    """Resolve local references (#/...) inside an OpenAPI document.

    Chained references are followed until a concrete schema is reached.
    A reference that is already on the resolution stack is replaced with a
    marker object so recursive schemas terminate. External references are
    reported instead of silently fetched, which keeps scans offline and
    prevents server-side request forgery through specification documents.
    """

    def __init__(self, document: dict[str, Any], *, strict: bool = False) -> None:
        self.document = copy.deepcopy(document)
        self.strict = strict
        self.resolved_refs = 0
        self.circular_refs: list[str] = []
        self.errors: list[str] = []

    def resolve(self) -> dict[str, Any]:
        resolved = self._resolve_node(self.document, depth=0, stack=())
        if not isinstance(resolved, dict):
            raise RefResolutionError("resolved document is not an object")
        return resolved

    def _record_error(self, message: str, exc_type: type[RefResolutionError]) -> None:
        if self.strict:
            raise exc_type(message)
        self.errors.append(message)

    def resolve_pointer(self, ref: str) -> Any:
        if not isinstance(ref, str):
            raise RefResolutionError(f"reference must be a string, got {type(ref).__name__}")
        if not ref.startswith("#"):
            raise ExternalRefError(
                f"external reference {ref!r} is not supported; bundle the document before scanning"
            )
        fragment = unquote(ref[1:])
        if fragment in ("", "/"):
            return copy.deepcopy(self.document)
        if not fragment.startswith("/"):
            raise RefResolutionError(f"unsupported reference fragment {ref!r}")
        current: Any = self.document
        for raw_token in fragment[1:].split("/"):
            token = raw_token.replace("~1", "/").replace("~0", "~")
            if isinstance(current, dict):
                if token not in current:
                    raise RefResolutionError(f"reference {ref!r} does not resolve at {token!r}")
                current = current[token]
            elif isinstance(current, list):
                try:
                    index = int(token)
                    current = current[index]
                except (ValueError, IndexError) as exc:
                    raise RefResolutionError(
                        f"reference {ref!r} has an invalid array index {token!r}"
                    ) from exc
            else:
                raise RefResolutionError(f"reference {ref!r} traverses a scalar at {token!r}")
        return copy.deepcopy(current)

    def _resolve_node(self, node: Any, *, depth: int, stack: tuple[str, ...]) -> Any:
        if depth > MAX_REF_DEPTH:
            self._record_error(
                f"reference resolution exceeded depth {MAX_REF_DEPTH}", RefResolutionError
            )
            return {CIRCULAR_KEY: "$depth-limit"}
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                if ref in stack:
                    if ref not in self.circular_refs:
                        self.circular_refs.append(ref)
                    return {CIRCULAR_KEY: ref}
                try:
                    target = self.resolve_pointer(ref)
                except ExternalRefError as exc:
                    self._record_error(str(exc), ExternalRefError)
                    return {"$unresolved": ref}
                except RefResolutionError as exc:
                    self._record_error(str(exc), RefResolutionError)
                    return {"$unresolved": ref}
                self.resolved_refs += 1
                resolved_target = self._resolve_node(target, depth=depth + 1, stack=stack + (ref,))
                siblings = {
                    key: self._resolve_node(value, depth=depth + 1, stack=stack)
                    for key, value in node.items()
                    if key != "$ref"
                }
                if isinstance(resolved_target, dict) and siblings:
                    merged = dict(resolved_target)
                    merged.update(siblings)
                    return merged
                return resolved_target
            return {
                key: self._resolve_node(value, depth=depth + 1, stack=stack)
                for key, value in node.items()
            }
        if isinstance(node, list):
            return [self._resolve_node(item, depth=depth + 1, stack=stack) for item in node]
        return node


def iter_refs(node: Any) -> Iterator[str]:
    """Yield every reference string found in a document."""

    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            yield ref
        for value in node.values():
            yield from iter_refs(value)
    elif isinstance(node, list):
        for item in node:
            yield from iter_refs(item)
