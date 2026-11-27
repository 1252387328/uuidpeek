# uuidpeek

Decode, validate and generate UUIDs (v1, v3, v4, v5, v6, v7, v8, Nil, Max), extracting RFC 9562 timestamps, variants, clock sequences and node metadata. Zero dependencies.

## Install

```bash
pip install .
```

Or run directly without installing:

```bash
python3 -m uuidpeek --help
```

## Usage

### Inspect UUIDs

```bash
uuidpeek inspect 0192c4e0-7c10-7a2b-8f12-3456789abcde
uuidpeek inspect urn:uuid:550e8400-e29b-41d4-a716-446655440000 --json
```

Accepts canonical hyphenated strings, 32-char hex, `{braced}` forms, and `urn:uuid:` URNs. For time-based UUIDs (`v1`, `v6`, `v7`), prints the exact UTC timestamp and internal fields.

### Generate UUIDs

```bash
uuidpeek gen v7 -n 3
uuidpeek gen v4
uuidpeek gen v6
uuidpeek gen v5 --namespace dns --name example.com
```

Note: `v1` and `v6` generation uses a random RFC 9562 multicast node by default instead of reading your network card MAC address.

### Sort time-based UUIDs

```bash
uuidpeek sort 0192c4e0-7c10-7000-8000-000000000001 01900000-0000-7000-8000-000000000001
```

Sorts chronologically by decoded timestamp when present (supporting mixed `v1`, `v6`, and `v7`), falling back to canonical order.

## Run tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT
