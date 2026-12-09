"""Canonical JSON: the exact bytes every signature and hash in AAB covers.

Rules (deliberately narrower than RFC 8785 so there is no number-formatting
ambiguity between implementations):

* object keys sorted by code point, no insignificant whitespace;
* strings emitted as UTF-8 (not ``\\u`` escaped), lone surrogates rejected;
* only ``None``, ``bool``, ``int``, ``str``, ``list``/``tuple`` and ``dict``
  with ``str`` keys are accepted. Floats are REJECTED: a value that needs a
  fraction (an amount) is carried as a decimal string. That removes the one
  place two encoders legitimately disagree.

A verifier in any language reproduces these bytes with a sorted-key compact
JSON encoder over the same value.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

_MAX_DEPTH = 64


class CanonicalError(ValueError):
    """A value that has no canonical encoding."""


def _check(value: Any, depth: int = 0) -> None:
    if depth > _MAX_DEPTH:
        raise CanonicalError("value nested too deeply")
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return
    if kind is str:
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalError("string is not encodable as UTF-8") from exc
        return
    if kind is float:
        raise CanonicalError("floats have no canonical form here; use a decimal string")
    if kind is list or kind is tuple:
        for item in value:
            _check(item, depth + 1)
        return
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise CanonicalError("object keys must be strings")
            _check(key, depth + 1)
            _check(item, depth + 1)
        return
    raise CanonicalError(f"type {kind.__name__} has no canonical form")


def canonical_bytes(value: Any) -> bytes:
    """The canonical encoding of ``value`` (see module docstring)."""
    _check(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_tagged(data: bytes) -> str:
    """``sha256:<hex>`` of ``data``."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    """``sha256:<hex>`` of the canonical encoding of ``value``."""
    return sha256_tagged(canonical_bytes(value))


def without(value: dict, *keys: str) -> dict:
    """A shallow copy of ``value`` without ``keys``."""
    return {k: v for k, v in value.items() if k not in keys}
