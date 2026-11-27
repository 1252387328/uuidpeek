"""Zero-dependency UUID inspector and RFC 9562 generator."""

from .core import (
    UUIDInfo,
    UUIDPeekError,
    generate_uuid,
    inspect_uuid,
    sort_uuids,
)

__all__ = [
    "UUIDInfo",
    "UUIDPeekError",
    "generate_uuid",
    "inspect_uuid",
    "sort_uuids",
]
__version__ = "0.1.0"
