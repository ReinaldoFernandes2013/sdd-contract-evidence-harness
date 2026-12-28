"""SHA-256 of media, models and strings (data-model.md TestMedia.sha256,
ValidationReceipt.value_sha256). Output is always 64 lowercase hex characters."""

from __future__ import annotations

import hashlib
from pathlib import Path

_CHUNK = 1024 * 1024


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


ZERO_HASH = "0" * 64
"""Placeholder hash used in the template manifest: marks an item as pending."""
