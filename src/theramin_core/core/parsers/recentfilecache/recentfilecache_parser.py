#!/usr/bin/env python3
r"""
recentfilecache_parser.py -- RecentFileCache.bcf ($windir\AppCompat\Programs, Windows 7 era).

One record per path. Entries have no timestamps, so timestamp is always None.

Runs as a standalone script, installed as th_recentfilecache_parser.py.

Credits:
  - Layout per Eric Zimmerman's RecentFileCacheFile.cs (RecentFileCacheParser),
    checked against his test fixture's bytes; libyal/dtformats' spec
    differs on the signature and length field and was not followed.

Layout:
    0   4 bytes  signature FE FF EE FF
    4   16 bytes three unknown uint32 + checksum
    20  entries until EOF: int32 character count (excluding NUL),
        that many UTF-16LE characters, 2-byte NUL

Usage:
    recentfilecache_parser.py RecentFileCache.bcf -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
from pathlib import Path
from typing import Optional

log = logging.getLogger("recentfilecache_parser")
SOURCE_TOOL = "recentfilecache_parser.py (verified against Eric Zimmerman's real RecentFileCacheFile.cs + its own committed test fixture bytes)"

_MAGIC = b"\xfe\xff\xee\xff"
_HEADER_SIZE = 20


def _read_bytes(path: Path) -> Optional[bytes]:
    try:
        with path.open("rb") as fh:
            return fh.read()
    except OSError as exc:
        log.warning("Could not read %s: %s", path, exc)
        return None


def _parse_header(data: bytes) -> Optional[dict]:
    if len(data) < _HEADER_SIZE or data[0:4] != _MAGIC:
        return None
    unknown1, unknown2, unknown3, checksum = struct.unpack_from("<IIII", data, 4)
    return {
        "unknown1": unknown1,
        "unknown2": unknown2,
        "unknown3": unknown3,
        "checksum": checksum,
    }


def _parse_entries(data: bytes) -> tuple[list[str], int]:
    entries: list[str] = []
    truncated = 0
    pos = _HEADER_SIZE
    while pos + 4 <= len(data):
        char_count = struct.unpack_from("<i", data, pos)[0]
        pos += 4
        if char_count < 0:
            truncated += 1
            break
        byte_len = char_count * 2
        if pos + byte_len > len(data):
            truncated += 1
            break
        try:
            entries.append(data[pos:pos + byte_len].decode("utf-16-le"))
        except UnicodeDecodeError:
            entries.append(data[pos:pos + byte_len].decode("utf-16-le", errors="replace"))
        pos += byte_len + 2
    return entries, truncated


def parse_file(
    bcf_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse one RecentFileCache.bcf. Never raises; stats["ok"] is False on failure."""
    stats = {"ok": False, "entry_records": 0, "truncated_entries": 0}
    data = _read_bytes(bcf_path)
    if data is None:
        return [], stats

    header = _parse_header(data)
    if header is None:
        log.warning("%s: not a RecentFileCache.bcf file (bad/missing signature)", bcf_path)
        return [], stats

    source_path = (evidence_paths or {}).get(str(bcf_path), str(bcf_path))
    entries, truncated = _parse_entries(data)
    stats["truncated_entries"] = truncated

    records: list[dict] = [{
        "timestamp": None,
        "timestamp_desc": None,
        "kind": "config",
        "artifact_type": "recentfilecache:header",
        "computer_name": computer_name,
        "user": None,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": header,
    }]

    for index, path in enumerate(entries):
        records.append({
            "timestamp": None,
            "timestamp_desc": None,
            "kind": "event",
            "artifact_type": "recentfilecache:entry",
            "computer_name": computer_name,
            "user": None,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": {"entry_index": index, "path": path},
        })
    stats["entry_records"] = len(entries)

    stats["ok"] = True
    return records, stats


def run(
    recentfilecache_bcf: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse RecentFileCache.bcf (a pathlib.Path or a dissect virtual path)."""
    if recentfilecache_bcf is None:
        return [], {"ok": False}
    return parse_file(recentfilecache_bcf, computer_name=computer_name, evidence_paths=evidence_paths)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _write_jsonl(records: list[dict], out) -> None:
    for rec in records:
        out.write(json.dumps(rec) + "\n")


def _write_json(records: list[dict], out) -> None:
    json.dump(records, out, indent=2)
    out.write("\n")


def _write_csv(records: list[dict], out) -> None:
    import csv

    envelope_fields = ["timestamp", "timestamp_desc", "kind", "artifact_type", "computer_name", "user", "source_tool", "source_path"]
    data_keys: list[str] = []
    seen: set[str] = set()
    for rec in records:
        for key in rec.get("data", {}):
            if key not in seen:
                seen.add(key)
                data_keys.append(key)

    writer = csv.DictWriter(out, fieldnames=envelope_fields + data_keys, restval="", extrasaction="ignore")
    writer.writeheader()
    for rec in records:
        row = {field: rec.get(field) for field in envelope_fields}
        for key, value in rec.get("data", {}).items():
            row[key] = json.dumps(value) if isinstance(value, (dict, list)) else value
        writer.writerow(row)


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse RecentFileCache.bcf (Amcache's Windows 7-era predecessor).")
    parser.add_argument("recentfilecache_bcf", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.recentfilecache_bcf, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("RecentFileCache.bcf could not be parsed")
    if stats.get("truncated_entries"):
        problems.append(f"{stats['truncated_entries']} truncated entr(ies)")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats.get("ok"):
        sys.exit(1)


if __name__ == "__main__":
    main()
