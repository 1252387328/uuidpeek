"""Command-line interface for uuidpeek."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .core import UUIDInfo, UUIDPeekError, generate_uuid, inspect_uuid, sort_uuids


def _read_inputs(positional: List[str]) -> List[str]:
    if positional:
        return positional
    if not sys.stdin.isatty():
        return [line.strip() for line in sys.stdin if line.strip()]
    return []


def _format_info(info: UUIDInfo) -> str:
    lines = [
        f"canonical: {info.canonical}",
        f"version:   {info.version if info.version is not None else info.kind} ({info.version_description})",
        f"variant:   {info.variant}",
    ]
    if info.timestamp_utc is not None:
        lines.append(f"time_utc:  {info.timestamp_utc} ({info.timestamp_unix_ms} ms)")
    for k, v in info.details.items():
        lines.append(f"{k + ':':10s} {v}")
    lines.append(f"hex:       {info.hex}")
    lines.append(f"base64url: {info.base64url}")
    lines.append(f"urn:       {info.urn}")
    for note in info.notes:
        lines.append(f"note:      {note}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="uuidpeek",
        description="Decode, validate and generate UUIDs (v1-v8, Nil, Max).",
    )
    parser.add_argument("--version", action="version", version=f"uuidpeek {__version__}")
    parser.add_argument("--json", action="store_true", help="Output JSON")

    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Decode and inspect one or more UUIDs")
    p_ins.add_argument("uuids", nargs="*", help="UUIDs to inspect (reads stdin if omitted)")

    p_gen = sub.add_parser("gen", help="Generate UUIDs")
    p_gen.add_argument(
        "kind",
        nargs="?",
        default="v7",
        choices=["v1", "v3", "v4", "v5", "v6", "v7", "v8", "nil", "max"],
        help="UUID version/kind (default: v7)",
    )
    p_gen.add_argument("-n", "--count", type=int, default=1, help="How many UUIDs to generate")
    p_gen.add_argument("--namespace", default=None, help="Namespace for v3/v5 (dns, url, oid, x500, or UUID)")
    p_gen.add_argument("--name", default=None, help="Name string for v3/v5")
    p_gen.add_argument("--unix-ms", type=int, default=None, help="Explicit Unix timestamp in ms for v1/v6/v7")

    p_sort = sub.add_parser("sort", help="Sort UUIDs by embedded timestamp (when present), then canonically")
    p_sort.add_argument("uuids", nargs="*", help="UUIDs to sort (reads stdin if omitted)")
    p_sort.add_argument("--desc", action="store_true", help="Sort descending")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "inspect":
            items = _read_inputs(args.uuids)
            if not items:
                raise UUIDPeekError("No UUIDs provided")
            infos = [inspect_uuid(x) for x in items]
            if args.json:
                payload = infos[0].to_dict() if len(infos) == 1 else [i.to_dict() for i in infos]
                print(json.dumps(payload, indent=2))
            else:
                print("\n\n".join(_format_info(i) for i in infos))
            return 0

        if args.command == "gen":
            if args.count < 1:
                raise UUIDPeekError("--count must be >= 1")
            generated = [
                generate_uuid(
                    args.kind,
                    namespace=args.namespace,
                    name=args.name,
                    unix_ms=args.unix_ms,
                )
                for _ in range(args.count)
            ]
            if args.json:
                print(json.dumps(generated, indent=2))
            else:
                for u in generated:
                    print(u)
            return 0

        if args.command == "sort":
            items = _read_inputs(args.uuids)
            ordered = sort_uuids(items, reverse=args.desc)
            if args.json:
                print(json.dumps([i.to_dict() for i in ordered], indent=2))
            else:
                for info in ordered:
                    suffix = f"  ({info.timestamp_utc})" if info.timestamp_utc else ""
                    print(f"{info.canonical}{suffix}")
            return 0

    except UUIDPeekError as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
