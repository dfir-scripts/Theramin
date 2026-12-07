#!/usr/bin/env python3
r"""
recyclebin_parser.py -- $Recycle.Bin\<SID>\$I metadata files.

One record per $I file: original path, original size, deletion time, and
whether the matching $R content file is still present.

Runs as a standalone script, installed as th_recyclebin_parser.py.

Credits:
  - $I layout cross-checked against Magnet Forensics, a SANS-referenced
    write-up, a public GitHub Gist decoder and the trashparse PyPI package.

$I layout:
    0   8 bytes  version: 1 (Vista-8.1) or 2 (Windows 10/11)
    8   int64    original file size
    16  FILETIME deletion time
    v1: 24       520 bytes UTF-16LE path, null-terminated
    v2: 24       int32 path length in characters; 28: that many UTF-16LE chars

Usage:
    recyclebin_parser.py '$Recycle.Bin' -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

try:
    from theramin_core.core.parsers.walk import walk_files
except ImportError:  # a standalone copy of this file: without the package, Path.rglob as before (an unreadable
    def walk_files(root, keep=None, skipped=None, logger=None):  # folder or file then stops it, as it used to)
        return iter([p for p in sorted(root.rglob("*")) if p.is_file() and (keep is None or keep(p))])

log = logging.getLogger("recyclebin_parser")
SOURCE_TOOL = "recyclebin_parser.py"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _filetime_to_iso(raw_8_bytes: bytes) -> Optional[str]:
    if len(raw_8_bytes) < 8:
        return None
    value = struct.unpack("<Q", raw_8_bytes)[0]
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _parse_i_file_bytes(raw: bytes) -> Optional[dict]:
    """Parse one $I file; None if it isn't a recognizable $I record."""
    if len(raw) < 24:
        return None

    version = struct.unpack_from("<Q", raw, 0)[0]
    file_size = struct.unpack_from("<q", raw, 8)[0]  # signed
    deleted_time = _filetime_to_iso(raw[16:24])

    if version == 1:
        if len(raw) < 24 + 520:
            return None
        path_bytes = raw[24:24 + 520]
        original_path = path_bytes.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    elif version == 2:
        if len(raw) < 28:
            return None
        filename_length_chars = struct.unpack_from("<i", raw, 24)[0]
        path_end = 28 + (filename_length_chars * 2)
        if filename_length_chars < 0 or path_end > len(raw):
            return None
        original_path = raw[28:path_end].decode("utf-16-le", errors="replace").rstrip("\x00")
    else:
        return None

    return {
        "format_version": version,
        "original_file_size": file_size,
        "deleted_time": deleted_time,
        "original_path": original_path,
    }


def run(
    recyclebin_dir: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse every $I file under `recyclebin_dir` (a pathlib.Path or a dissect
    virtual path). The SID is the $I file's parent directory name. Never raises."""
    stats = {"files_found": 0, "files_parsed": 0, "files_failed": 0}
    records: list[dict] = []

    try:
        if not recyclebin_dir.exists():
            return [], stats
        # past a folder or file a damaged image can't give (walk_files: logged, the rest parsed)
        candidates = list(walk_files(recyclebin_dir, lambda p: p.name.startswith("$I"), logger=log))
    except OSError as exc:
        log.warning("Could not walk %s: %s", recyclebin_dir, exc)
        return [], stats

    for i_path in sorted(candidates, key=str):
        stats["files_found"] += 1
        try:
            with i_path.open("rb") as fh:
                raw = fh.read()
        except OSError as exc:
            log.warning("Could not read %s: %s", i_path, exc)
            stats["files_failed"] += 1
            continue

        parsed = _parse_i_file_bytes(raw)
        if parsed is None:
            log.warning("Could not parse %s as a $I record (unrecognized format/truncated)", i_path)
            stats["files_failed"] += 1
            continue

        sid = i_path.parent.name
        r_path = i_path.parent / ("$R" + i_path.name[2:])
        try:
            content_still_present = r_path.exists()
        except OSError:
            content_still_present = None

        source_path = (evidence_paths or {}).get(str(i_path), str(i_path))
        content_path = (evidence_paths or {}).get(str(r_path), str(r_path)) if content_still_present else None

        records.append({
            "timestamp": parsed["deleted_time"],
            "timestamp_desc": "Content Deletion Time" if parsed["deleted_time"] else None,
            "kind": "event",
            "artifact_type": "recyclebin:deleted_item",
            "computer_name": computer_name,
            "user": sid,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": {
                "sid": sid,
                "original_path": parsed["original_path"],
                "original_file_size": parsed["original_file_size"],
                "deleted_time": parsed["deleted_time"],
                "format_version": parsed["format_version"],
                "content_still_present": content_still_present,
                "content_path": content_path,
            },
        })
        stats["files_parsed"] += 1

    return records, stats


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
    """Envelope fields, then every data key in first-seen order."""
    envelope_fields = ["timestamp", "timestamp_desc", "kind", "artifact_type", "computer_name", "user", "source_tool", "source_path"]
    data_keys: list[str] = []
    for rec in records:
        for key in rec.get("data", {}):
            if key not in data_keys:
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
    parser = argparse.ArgumentParser(description="Parse $Recycle.Bin $I metadata files.")
    parser.add_argument("recyclebin_dir", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.recyclebin_dir, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if stats["files_failed"]:
        problems.append(f"{stats['files_failed']} of {stats['files_found']} file(s) could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()
