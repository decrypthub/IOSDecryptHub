"""PC-only connection labels and proven USB ownership. Not device authentication."""
from __future__ import annotations
import unicodedata


def connection_label(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("invalid_connection_label")
    text = value.strip()
    if len(text) > 64 or any(unicodedata.category(c).startswith("C") for c in value):
        raise ValueError("invalid_connection_label")
    return text
