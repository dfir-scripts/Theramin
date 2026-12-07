#!/usr/bin/env python3
r"""
lnk2j.py -- Windows LNK (shortcut) files, one record per .lnk.

Runs as a standalone script, installed as th_lnk_parser.py.

Credits:
  - A revision of dfir-scripts' lnk2j.py (github.com/dfir-scripts/lnk2j):
    the same LnkParse3 parse, with LnkParse3's own nested output
    (header/target/link_info/data/extra) kept as-is inside `data`.
  - LNK decoding by LnkParse3.

Records: one lnk_file (config, timed by the .lnk file's own modified time)
and one lnk_event per time: the .lnk's created and modified times (first
and last opened, for a Recent-folder shortcut) and the target's created,
modified and accessed times from data.header (Plaso's windows:lnk:link
wording).

source_macb: supplied by the caller in-app. Run standalone, it is read
from the ntfs-3g `system.ntfs_times` xattr ($STANDARD_INFORMATION
created/modified/accessed/MFT-entry-modified) when the input is on an
ntfs-3g mount, otherwise modified/accessed from stat().

Usage:
    lnk2j.py <file or dir> [<file or dir> ...] [-o out.jsonl] [--format jsonl|json|csv] [--comp-name NAME] [-v]
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import struct
import sys
import re
import warnings
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

try:
    from theramin_core.core.parsers.walk import walk_files
except ImportError:  # a standalone copy of this file: without the package, Path.rglob as before (an unreadable
    def walk_files(root, keep=None, skipped=None, logger=None):  # folder or file then stops it, as it used to)
        return iter([p for p in sorted(root.rglob("*")) if p.is_file() and (keep is None or keep(p))])

try:
    from LnkParse3.lnk_file import LnkFile
except ImportError:
    sys.exit(
        "Missing dependency: LnkParse3. Install it with:\n"
        "    pip install LnkParse3 --break-system-packages"
    )

log = logging.getLogger("lnk2j")

SOURCE_TOOL = "lnk2j.py (LnkParse3)"


@dataclass
class SourceMACB:
    """The .lnk file's own times on the source volume, when a caller passes them (any dataclass with these
    fields works).
    """
    created: Optional[str] = None
    modified: Optional[str] = None
    accessed: Optional[str] = None
    mft_entry_modified: Optional[str] = None


def _normalize(obj):
    """Recursively convert LnkParse3's datetime objects to ISO-8601 UTC strings."""
    if isinstance(obj, datetime):
        dt = obj if obj.tzinfo else obj.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(obj, dict):
        return {k: _normalize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize(v) for v in obj]
    return obj


LNK_HEADER = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


def _unreadable_reason(data: bytes) -> Optional[str]:
    """Why bytes that failed to parse aren't a shortcut, when that can be said plainly; else None
    (then the library's error is the reason). A file whose clusters were allocated but never written
    (an unclean shutdown, data not flushed) reads as all zeros."""
    if not data:
        return "empty file (0 bytes)"
    if not data.strip(b"\0"):
        return f"all zero bytes ({len(data):,} bytes): the file's content was never written or was wiped"
    if not data.startswith(LNK_HEADER[:4]):
        return f"not a shortcut file: starts {data[:4].hex(' ').upper()}, a .lnk starts 4C 00 00 00"
    if len(data) < 76:
        return f"truncated: {len(data)} bytes, shorter than a shortcut's 76-byte header"
    if not data.startswith(LNK_HEADER):
        return "not a shortcut file: the header's class ID isn't the Shell Link one (00021401-...-46)"
    return None


def parse_file(
    lnk_path: Path, source_macb: Optional[SourceMACB] = None, evidence_paths: Optional[dict] = None,
) -> Optional[dict]:
    """
    Parse a single .lnk file. Returns the standard artifact envelope dict,
    or None (failure already logged) if it couldn't be opened or parsed.
    `lnk_path` may be a real Path or a dissect virtual path.
    """
    try:
        with lnk_path.open("rb") as fh:
            lnk = LnkFile(fh)
            raw_data = lnk.get_json()
    except Exception as exc:  # noqa: BLE001 -- malformed LNK data raises assorted errors; logged and counted
        try:
            with lnk_path.open("rb") as fh:
                reason = _unreadable_reason(fh.read(1 << 20))
        except OSError:
            reason = None
        if reason:
            log.warning("Could not parse %s: %s", lnk_path, reason)
        else:
            log.warning("Could not parse %s: %s: %s", lnk_path, type(exc).__name__, exc)
        return None

    data = _normalize(raw_data)
    macb = source_macb if source_macb is not None else SourceMACB()
    source_path = (evidence_paths or {}).get(str(lnk_path), str(lnk_path))

    return {
        "timestamp": macb.modified,
        "timestamp_desc": "Content Modification Time" if macb.modified else None,
        "kind": "config",
        "artifact_type": "lnk_file",
        "computer_name": None,  # filled in by run() below
        "user": None,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": {
            **data,
            "source_macb": {
                "created": macb.created,
                "modified": macb.modified,
                "accessed": macb.accessed,
                "mft_entry_modified": macb.mft_entry_modified,
            },
        },
    }


_LNK_EVENTS = (
    ("lnk_created", "source", "created", "Creation Time"),
    ("lnk_modified", "source", "modified", "Content Modification Time"),
    ("target_created", "header", "creation_time", "Creation Time"),
    ("target_modified", "header", "modified_time", "Content Modification Time"),
    ("target_accessed", "header", "accessed_time", "Last Access Time"),
)


def time_events(record: dict) -> list[dict]:
    """One lnk_event per time in an lnk_file record."""
    d = record["data"]
    header = d.get("header") or {}
    link_info = d.get("link_info") or {}
    payload = d.get("data") or {}
    target = link_info.get("local_base_path") or payload.get("relative_path")
    events = []
    for event, where, field, desc in _LNK_EVENTS:
        when = (d.get("source_macb") or {}).get(field) if where == "source" else header.get(field)
        if not when:
            continue
        events.append({
            "timestamp": when,
            "timestamp_desc": desc,
            "kind": "event",
            "artifact_type": "lnk_event",
            "computer_name": record["computer_name"],
            "user": record["user"],
            "source_tool": record["source_tool"],
            "source_path": record["source_path"],
            "data": {"event": event, "target_path": target},
        })
    return events


def iter_lnk_files(path: Path) -> Iterator[Path]:
    """Yield .lnk files under `path` (case-insensitive), recursing if it's a directory."""
    if path.is_file():
        if path.suffix.lower() == ".lnk":
            yield path
        else:
            log.warning("Skipping %s: not a .lnk file", path)
        return

    if path.is_dir():
        # past a folder or file a damaged image can't give (walk_files: logged, the rest parsed)
        yield from walk_files(path, lambda p: p.suffix.lower() == ".lnk", logger=log)
        return

    log.error("Path does not exist: %s", path)


def run(
    target: Path,
    computer_name: Optional[str] = None,
    source_macb_lookup: Optional[dict] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse every .lnk file under `target`. Returns (records, stats)."""
    records: list[dict] = []
    stats = {"files_found": 0, "files_parsed": 0, "files_failed": 0}
    macb_lookup = source_macb_lookup or {}

    for lnk_path in iter_lnk_files(target):
        stats["files_found"] += 1
        record = parse_file(lnk_path, source_macb=macb_lookup.get(str(lnk_path)), evidence_paths=evidence_paths)

        if record is None:
            stats["files_failed"] += 1
            continue

        stats["files_parsed"] += 1
        record["computer_name"] = computer_name
        records.append(record)
        records.extend(time_events(record))

    return records, stats


# ---------------------------------------------------------------------------
# Standalone source_macb
# ---------------------------------------------------------------------------

def _filetime_iso(value: int) -> Optional[str]:
    if not value:
        return None
    dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch_iso(value: float) -> str:
    return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def filesystem_macb(path: Path) -> SourceMACB:
    """ntfs-3g's system.ntfs_times (four FILETIMEs: created, modified,
    accessed, MFT entry modified), else modified/accessed from stat()."""
    try:
        created, modified, accessed, changed = struct.unpack("<4Q", os.getxattr(path, "system.ntfs_times")[:32])
        return SourceMACB(_filetime_iso(created), _filetime_iso(modified), _filetime_iso(accessed), _filetime_iso(changed))
    except (OSError, AttributeError, struct.error):
        pass
    try:
        st = path.stat()
    except OSError:
        return SourceMACB()
    return SourceMACB(modified=_epoch_iso(st.st_mtime), accessed=_epoch_iso(st.st_atime))


class _FilesystemMACBLookup:
    """Stands in for run()'s source_macb_lookup dict, reading each file's times on demand."""

    def get(self, path_str: str) -> SourceMACB:
        return filesystem_macb(Path(path_str))


# ---------------------------------------------------------------------------
# Output writers
# ---------------------------------------------------------------------------

def _write_jsonl(records: list[dict], out) -> None:
    for rec in records:
        out.write(json.dumps(rec) + "\n")


def _write_json(records: list[dict], out) -> None:
    json.dump(records, out, indent=2)
    out.write("\n")


def _write_csv(records: list[dict], out) -> None:
    import csv

    fieldnames = [
        "timestamp", "timestamp_desc", "kind", "computer_name", "source_path",
        "target_path", "relative_path", "working_directory",
        "command_line_arguments", "icon_location",
        "location", "local_base_path", "net_name", "device_name",
        "volume_label", "drive_serial_number",
        "machine_identifier", "droid_volume_identifier", "droid_file_identifier",
        "birth_droid_volume_identifier", "birth_droid_file_identifier",
        "target_created", "target_modified", "target_accessed",
        "source_created", "source_modified", "source_accessed", "source_mft_entry_modified",
        "target_id_list_json", "extra_json",
    ]
    writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()

    for rec in records:
        if rec["artifact_type"] != "lnk_file":
            continue  # the lnk_event times are this row's target_*/source_* columns
        d = rec["data"]
        header = d.get("header", {})
        link_info = d.get("link_info", {})
        location_info = link_info.get("location_info", {})
        extra = d.get("extra", {})
        tracker = extra.get("DISTRIBUTED_LINK_TRACKER_BLOCK", {})
        payload = d.get("data", {})  # LnkParse3's own "data" sub-dict: target_path/arguments/etc.
        macb = d.get("source_macb", {})

        writer.writerow({
            "timestamp": rec["timestamp"],
            "timestamp_desc": rec["timestamp_desc"],
            "kind": rec["kind"],
            "computer_name": rec["computer_name"],
            "source_path": rec["source_path"],
            "target_path": payload.get("target_path"),
            "relative_path": payload.get("relative_path"),
            "working_directory": payload.get("working_directory"),
            "command_line_arguments": payload.get("command_line_arguments"),
            "icon_location": payload.get("icon_location"),
            "location": link_info.get("location"),
            "local_base_path": link_info.get("local_base_path"),
            "net_name": location_info.get("net_name"),
            "device_name": location_info.get("device_name"),
            "volume_label": location_info.get("volume_label"),
            "drive_serial_number": location_info.get("drive_serial_number"),
            "machine_identifier": tracker.get("machine_identifier"),
            "droid_volume_identifier": tracker.get("droid_volume_identifier"),
            "droid_file_identifier": tracker.get("droid_file_identifier"),
            "birth_droid_volume_identifier": tracker.get("birth_droid_volume_identifier"),
            "birth_droid_file_identifier": tracker.get("birth_droid_file_identifier"),
            "target_created": header.get("creation_time"),
            "target_modified": header.get("modified_time"),
            "target_accessed": header.get("accessed_time"),
            "source_created": macb.get("created"),
            "source_modified": macb.get("modified"),
            "source_accessed": macb.get("accessed"),
            "source_mft_entry_modified": macb.get("mft_entry_modified"),
            "target_id_list_json": json.dumps(d.get("target", {})),
            "extra_json": json.dumps(extra),
        })


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _summarize(count: int, problems: list[str], *outputs, note: Optional[str] = None) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    counted = f"{count} record{'' if count == 1 else 's'}" if count else "nothing found"
    print(f"{name}: {counted}{f' ({note})' if note else ''} -> {where}", file=sys.stderr)

def _split_lnkparse3_warnings(caught) -> list:
    """Return LnkParse3's warnings from a catch_warnings() record; re-emit the rest.
    LnkParse3 warns, without failing, on blocks it can't decode or root-folder
    sort indexes missing from its table; those are counted in the summary
    (each listed with -v) instead of printed one by one."""
    lnk, known = [], []
    for w in caught:
        if "LnkParse3" in (w.filename or ""):
            (known if _KNOWN_LNKPARSE3.match(str(w.message)) else lnk).append(w)
        else:
            warnings.showwarning(w.message, w.category, w.filename, w.lineno)
    for message in sorted({str(w.message) for w in lnk}):
        log.debug("LnkParse3 warning (%d x): %s", sum(str(w.message) == message for w in lnk), message)
    for message in sorted({str(w.message) for w in known}):
        log.debug("LnkParse3 warning, known and not counted (%d x): %s", sum(str(w.message) == message for w in known), message)
    return lnk


# LnkParse3 warnings that lose nothing and aren't counted: root-folder sort index 0x70 (it prints the hex digits, the
# record's sort_index_value is 112), which its table lacks -- Control Panel items (GUID 26EE0668-...) in Recent
# shortcuts and jump lists on real hosts (2026-11-13). The record keeps the value and the GUID; only the label is
# "Unknown".
_KNOWN_LNKPARSE3 = re.compile(r"^Not implemented sort_index_value 70 in RootFolder\.SORT_INDEX\.")



def main() -> None:
    parser = argparse.ArgumentParser(
        description="Parse Windows LNK (shortcut) files using LnkParse3. Outputs JSONL by default.",
    )
    parser.add_argument("file_or_directory", type=Path, nargs="+", help="One or more .lnk files or directories of them")
    parser.add_argument(
        "--format", choices=["jsonl", "json", "csv"], default="jsonl",
        help="Output format (default: jsonl)",
    )
    parser.add_argument("-o", "--output", type=Path, default=None, help="Write to this file instead of stdout")
    parser.add_argument("--comp-name", default=None, help="Computer name to stamp into every record's envelope")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging to stderr")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    with warnings.catch_warnings(record=True) as caught:
        warnings.filterwarnings("always", module="LnkParse3")  # count every one; other warnings keep their default handling
        records: list[dict] = []
        stats = {"files_found": 0, "files_parsed": 0, "files_failed": 0}
        for target in args.file_or_directory:
            target_records, target_stats = run(target, computer_name=args.comp_name, source_macb_lookup=_FilesystemMACBLookup())
            records.extend(target_records)
            for key in stats:
                stats[key] += target_stats[key]

        out = open(args.output, "w") if args.output else sys.stdout
        try:
            {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
        finally:
            if args.output:
                out.close()
    lnk_warnings = _split_lnkparse3_warnings(caught)

    problems = []
    if stats["files_failed"]:
        problems.append(f"{stats['files_failed']} of {stats['files_found']} file(s) could not be parsed")
    written = len(records) if args.format != "csv" else sum(r["artifact_type"] == "lnk_file" for r in records)
    _summarize(written, problems, args.output or "stdout",
               note=f"{len(lnk_warnings)} LnkParse3 warning{'s' if len(lnk_warnings) != 1 else ''}" if lnk_warnings else None)
    if stats["files_failed"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
