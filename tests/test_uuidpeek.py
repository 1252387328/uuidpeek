import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from uuidpeek.cli import main
from uuidpeek.core import UUIDPeekError, generate_uuid, inspect_uuid, sort_uuids


class TestInspectAndGenerate(unittest.TestCase):
    def test_nil_and_max(self) -> None:
        nil_info = inspect_uuid("00000000-0000-0000-0000-000000000000")
        self.assertEqual(nil_info.kind, "nil")
        self.assertIsNone(nil_info.version)

        max_info = inspect_uuid("ffffffff-ffff-ffff-ffff-ffffffffffff")
        self.assertEqual(max_info.kind, "max")
        self.assertIsNone(max_info.version)

    def test_v7_roundtrip_timestamp(self) -> None:
        ts_ms = 1_735_689_600_123  # 2025-01-01T00:00:00.123Z
        u = generate_uuid("v7", unix_ms=ts_ms)
        info = inspect_uuid(u)
        self.assertEqual(info.version, 7)
        self.assertEqual(info.variant, "RFC 4122 / RFC 9562")
        self.assertEqual(info.timestamp_unix_ms, ts_ms)
        self.assertEqual(info.timestamp_utc, "2025-01-01T00:00:00.123Z")

    def test_v1_and_v6_roundtrip(self) -> None:
        ts_ms = 1_700_000_000_000  # 2023-11-14T22:13:20.000Z
        for ver_name, ver_num in (("v1", 1), ("v6", 6)):
            u = generate_uuid(ver_name, unix_ms=ts_ms)
            info = inspect_uuid(u)
            self.assertEqual(info.version, ver_num)
            self.assertEqual(info.timestamp_unix_ms, ts_ms)
            self.assertTrue(info.details["node_multicast"])

    def test_v3_and_v5_deterministic(self) -> None:
        v5 = generate_uuid("v5", namespace="dns", name="example.com")
        self.assertEqual(v5, "cfbff0d1-9375-5685-968c-48ce8b15ae17")
        info = inspect_uuid(v5)
        self.assertEqual(info.version, 5)

        v3 = generate_uuid("v3", namespace="dns", name="example.com")
        self.assertEqual(inspect_uuid(v3).version, 3)

    def test_non_canonical_formats(self) -> None:
        info = inspect_uuid("urn:uuid:550E8400-E29B-41D4-A716-446655440000")
        self.assertEqual(info.canonical, "550e8400-e29b-41d4-a716-446655440000")
        self.assertEqual(info.version, 4)
        self.assertTrue(any("canonical" in n for n in info.notes))

    def test_sort_mixed_time_versions(self) -> None:
        early = generate_uuid("v1", unix_ms=1_600_000_000_000)
        mid = generate_uuid("v6", unix_ms=1_700_000_000_000)
        late = generate_uuid("v7", unix_ms=1_800_000_000_000)
        rand = generate_uuid("v4")
        ordered = sort_uuids([rand, late, early, mid])
        self.assertEqual([i.canonical for i in ordered], [early, mid, late, rand])

    def test_invalid_uuid_raises(self) -> None:
        with self.assertRaises(UUIDPeekError):
            inspect_uuid("not-a-uuid")


class TestCLI(unittest.TestCase):
    def test_cli_inspect_and_error(self) -> None:
        u = generate_uuid("v7", unix_ms=1_735_689_600_000)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--json", "inspect", u])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["version"], 7)
        self.assertEqual(data["timestamp_utc"], "2025-01-01T00:00:00.000Z")

        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["inspect", "bad"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
