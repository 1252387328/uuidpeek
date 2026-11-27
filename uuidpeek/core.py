"""Core UUID decoding, validation, RFC 9562 v6/v7 generation and sorting."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
import secrets
import time
import uuid as _uuid
from typing import Dict, Iterable, List, Optional, Tuple

# 100-nanosecond intervals between 1582-10-15T00:00:00Z and 1970-01-01T00:00:00Z
_GREGORIAN_EPOCH_OFFSET_100NS = 0x01B21DD213814000

_CANONICAL_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

_VERSION_DESCRIPTIONS: Dict[int, str] = {
    1: "Gregorian time-based (MAC node)",
    2: "DCE Security",
    3: "Name-based (MD5)",
    4: "Random",
    5: "Name-based (SHA-1)",
    6: "Reordered Gregorian time-based (RFC 9562)",
    7: "Unix epoch millisecond time-based (RFC 9562)",
    8: "Custom layout (RFC 9562)",
}

_WELL_KNOWN_NAMESPACES: Dict[str, _uuid.UUID] = {
    "dns": _uuid.NAMESPACE_DNS,
    "url": _uuid.NAMESPACE_URL,
    "oid": _uuid.NAMESPACE_OID,
    "x500": _uuid.NAMESPACE_X500,
}


class UUIDPeekError(ValueError):
    """Raised when a UUID input or generator option is invalid."""


@dataclass(frozen=True)
class UUIDInfo:
    raw: str
    canonical: str
    hex: str
    urn: str
    base64url: str
    integer: int
    kind: str
    version: Optional[int]
    version_description: str
    variant: str
    timestamp_utc: Optional[str] = None
    timestamp_unix_ms: Optional[int] = None
    details: Dict[str, object] = field(default_factory=dict)
    notes: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, object]:
        out: Dict[str, object] = {
            "raw": self.raw,
            "canonical": self.canonical,
            "hex": self.hex,
            "urn": self.urn,
            "base64url": self.base64url,
            "integer": str(self.integer),
            "kind": self.kind,
            "version": self.version,
            "version_description": self.version_description,
            "variant": self.variant,
        }
        if self.timestamp_utc is not None:
            out["timestamp_utc"] = self.timestamp_utc
            out["timestamp_unix_ms"] = self.timestamp_unix_ms
        if self.details:
            out["details"] = self.details
        if self.notes:
            out["notes"] = list(self.notes)
        return out


def _detect_variant(byte8: int) -> str:
    if (byte8 & 0x80) == 0x00:
        return "NCS backward compatibility"
    if (byte8 & 0xC0) == 0x80:
        return "RFC 4122 / RFC 9562"
    if (byte8 & 0xE0) == 0xC0:
        return "Microsoft COM/DCOM"
    return "Reserved for future definition"


def _gregorian_100ns_to_utc(ts_100ns: int) -> Tuple[str, int]:
    unix_100ns = ts_100ns - _GREGORIAN_EPOCH_OFFSET_100NS
    unix_us = unix_100ns // 10
    unix_ms = unix_100ns // 10_000
    secs, micros = divmod(unix_us, 1_000_000)
    dt = datetime.fromtimestamp(secs, tz=timezone.utc).replace(microsecond=micros)
    return dt.isoformat().replace("+00:00", "Z"), unix_ms


def _unix_ms_to_utc(unix_ms: int) -> str:
    secs, ms = divmod(unix_ms, 1000)
    dt = datetime.fromtimestamp(secs, tz=timezone.utc).replace(microsecond=ms * 1000)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _format_node(node_int: int) -> str:
    raw = f"{node_int:012x}"
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2))


def inspect_uuid(raw: str) -> UUIDInfo:
    """Decode and analyze any UUID string (canonical, hex, braced, or URN)."""
    text = raw.strip()
    if not text:
        raise UUIDPeekError("Empty UUID string")

    try:
        u = _uuid.UUID(text)
    except ValueError as exc:
        raise UUIDPeekError(f"Invalid UUID '{raw}': {exc}") from exc

    raw_bytes = u.bytes
    canonical = str(u)
    b64url = base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")
    notes: List[str] = []

    if not _CANONICAL_RE.match(text):
        notes.append("Input is valid but not in canonical lowercase hyphenated form")

    if u.int == 0:
        return UUIDInfo(
            raw=text,
            canonical=canonical,
            hex=u.hex,
            urn=u.urn,
            base64url=b64url,
            integer=u.int,
            kind="nil",
            version=None,
            version_description="Nil UUID (all zeros, RFC 9562)",
            variant="Special (Nil)",
            notes=tuple(notes),
        )

    if u.int == (1 << 128) - 1:
        return UUIDInfo(
            raw=text,
            canonical=canonical,
            hex=u.hex,
            urn=u.urn,
            base64url=b64url,
            integer=u.int,
            kind="max",
            version=None,
            version_description="Max UUID (all ones, RFC 9562)",
            variant="Special (Max)",
            notes=tuple(notes),
        )

    variant = _detect_variant(raw_bytes[8])
    version_nibble = (raw_bytes[6] >> 4) & 0x0F
    version_desc = _VERSION_DESCRIPTIONS.get(version_nibble, f"Unknown / non-standard (nibble {version_nibble})")
    if variant != "RFC 4122 / RFC 9562":
        notes.append(f"Non-RFC variant bits detected ({variant}); version field may not follow RFC 9562")

    ts_utc: Optional[str] = None
    ts_ms: Optional[int] = None
    details: Dict[str, object] = {}

    if variant == "RFC 4122 / RFC 9562":
        if version_nibble == 1:
            time_low = int.from_bytes(raw_bytes[0:4], "big")
            time_mid = int.from_bytes(raw_bytes[4:6], "big")
            time_hi = int.from_bytes(raw_bytes[6:8], "big") & 0x0FFF
            ts_100ns = (time_hi << 48) | (time_mid << 32) | time_low
            ts_utc, ts_ms = _gregorian_100ns_to_utc(ts_100ns)
            clock_seq = int.from_bytes(raw_bytes[8:10], "big") & 0x3FFF
            node_int = int.from_bytes(raw_bytes[10:16], "big")
            is_multicast = bool(raw_bytes[10] & 0x01)
            details = {
                "clock_seq": clock_seq,
                "node": _format_node(node_int),
                "node_multicast": is_multicast,
            }
            if is_multicast:
                notes.append("Node has multicast bit set (typically random rather than a hardware MAC)")

        elif version_nibble == 6:
            time_high = int.from_bytes(raw_bytes[0:4], "big")
            time_mid = int.from_bytes(raw_bytes[4:6], "big")
            time_low = int.from_bytes(raw_bytes[6:8], "big") & 0x0FFF
            ts_100ns = (time_high << 28) | (time_mid << 12) | time_low
            ts_utc, ts_ms = _gregorian_100ns_to_utc(ts_100ns)
            clock_seq = int.from_bytes(raw_bytes[8:10], "big") & 0x3FFF
            node_int = int.from_bytes(raw_bytes[10:16], "big")
            is_multicast = bool(raw_bytes[10] & 0x01)
            details = {
                "clock_seq": clock_seq,
                "node": _format_node(node_int),
                "node_multicast": is_multicast,
            }

        elif version_nibble == 7:
            unix_ms = int.from_bytes(raw_bytes[0:6], "big")
            ts_ms = unix_ms
            ts_utc = _unix_ms_to_utc(unix_ms)
            rand_a = int.from_bytes(raw_bytes[6:8], "big") & 0x0FFF
            rand_b = int.from_bytes(raw_bytes[8:16], "big") & ((1 << 62) - 1)
            details = {
                "rand_a": f"0x{rand_a:03x}",
                "rand_b": f"0x{rand_b:016x}",
            }

    return UUIDInfo(
        raw=text,
        canonical=canonical,
        hex=u.hex,
        urn=u.urn,
        base64url=b64url,
        integer=u.int,
        kind="standard",
        version=version_nibble,
        version_description=version_desc,
        variant=variant,
        timestamp_utc=ts_utc,
        timestamp_unix_ms=ts_ms,
        details=details,
        notes=tuple(notes),
    )


def _random_multicast_node() -> int:
    # Set IEEE 802 multicast bit (LSB of first octet) per RFC 9562 privacy guidance
    return secrets.randbits(48) | (1 << 40)


def _resolve_namespace(ns: Optional[str]) -> _uuid.UUID:
    if not ns:
        raise UUIDPeekError("v3 and v5 require --namespace (dns, url, oid, x500, or a UUID)")
    key = ns.strip().lower()
    if key in _WELL_KNOWN_NAMESPACES:
        return _WELL_KNOWN_NAMESPACES[key]
    try:
        return _uuid.UUID(ns.strip())
    except ValueError as exc:
        raise UUIDPeekError(f"Invalid namespace '{ns}': {exc}") from exc


def generate_uuid(
    kind: str,
    *,
    namespace: Optional[str] = None,
    name: Optional[str] = None,
    unix_ms: Optional[int] = None,
) -> str:
    """Generate a UUID of the requested version (v1, v3, v4, v5, v6, v7, nil, max)."""
    k = kind.strip().lower()
    if k == "nil":
        return "00000000-0000-0000-0000-000000000000"
    if k == "max":
        return "ffffffff-ffff-ffff-ffff-ffffffffffff"
    if k == "v4":
        return str(_uuid.uuid4())
    if k == "v3":
        if name is None:
            raise UUIDPeekError("v3 requires --name")
        return str(_uuid.uuid3(_resolve_namespace(namespace), name))
    if k == "v5":
        if name is None:
            raise UUIDPeekError("v5 requires --name")
        return str(_uuid.uuid5(_resolve_namespace(namespace), name))

    if k == "v7":
        ms = int(time.time() * 1000) if unix_ms is None else unix_ms
        if ms < 0 or ms >= (1 << 48):
            raise UUIDPeekError(f"Timestamp ms out of 48-bit range: {ms}")
        rand_a = secrets.randbits(12)
        rand_b = secrets.randbits(62)
        val = (ms << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
        return str(_uuid.UUID(int=val))

    if k in ("v1", "v6"):
        if unix_ms is None:
            ts_100ns = (time.time_ns() // 100) + _GREGORIAN_EPOCH_OFFSET_100NS
        else:
            ts_100ns = (unix_ms * 10_000) + _GREGORIAN_EPOCH_OFFSET_100NS
        if ts_100ns < 0 or ts_100ns >= (1 << 60):
            raise UUIDPeekError("Timestamp out of 60-bit Gregorian range")
        clock_seq = secrets.randbits(14)
        node = _random_multicast_node()
        if k == "v1":
            time_low = ts_100ns & 0xFFFFFFFF
            time_mid = (ts_100ns >> 32) & 0xFFFF
            time_hi = (ts_100ns >> 48) & 0x0FFF
            val = (
                (time_low << 96)
                | (time_mid << 80)
                | (0x1 << 76)
                | (time_hi << 64)
                | (0b10 << 62)
                | (clock_seq << 48)
                | node
            )
            return str(_uuid.UUID(int=val))
        else:
            time_high = (ts_100ns >> 28) & 0xFFFFFFFF
            time_mid = (ts_100ns >> 12) & 0xFFFF
            time_low = ts_100ns & 0x0FFF
            val = (
                (time_high << 96)
                | (time_mid << 80)
                | (0x6 << 76)
                | (time_low << 64)
                | (0b10 << 62)
                | (clock_seq << 48)
                | node
            )
            return str(_uuid.UUID(int=val))

    if k == "v8":
        # Random RFC 9562 v8 template (custom bits filled with CSPRNG)
        a = secrets.randbits(48)
        b = secrets.randbits(12)
        c = secrets.randbits(62)
        val = (a << 80) | (0x8 << 76) | (b << 64) | (0b10 << 62) | c
        return str(_uuid.UUID(int=val))

    raise UUIDPeekError(f"Unsupported UUID kind '{kind}' (expected v1, v3, v4, v5, v6, v7, v8, nil, max)")


def sort_uuids(raw_uuids: Iterable[str], *, reverse: bool = False) -> List[UUIDInfo]:
    """Sort UUIDs chronologically by embedded timestamp (when available), then canonically."""
    items = [inspect_uuid(x) for x in raw_uuids]

    def _key(info: UUIDInfo) -> Tuple[int, int, str]:
        if info.timestamp_unix_ms is not None:
            return (0, info.timestamp_unix_ms, info.canonical)
        return (1, 0, info.canonical)

    return sorted(items, key=_key, reverse=reverse)
