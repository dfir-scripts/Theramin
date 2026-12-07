#!/usr/bin/env python3
r"""
usnjrnl_parser.py -- USN Journal ($Extend\$UsnJrnl:$J) records.

Runs as a standalone script, installed as th_usnjrnl_parser.py.

Credits:
  - Adapted from usnparser, Adam Witt (PoorBillionaire), Apache 2.0
    (github.com/PoorBillionaire/USN-Journal-Parser). The record layout
    (<2H4Q4I2H header + inline UTF-16LE name) and record scanning are
    unchanged from it; usnparser in turn credits Willi Ballenthin's and
    Dave Lassalle's earlier USN parsers.

Full paths: given an $MFT lookup keyed by (entry, sequence), each record's
parent reference is resolved to a path. A parent whose entry number now
has a different sequence (reused slot) is left unresolved.

Usage:
    usnjrnl_parser.py '$J' -o out.jsonl [--mft-jsonl mft.jsonl] [--format jsonl|json|csv] [--comp-name NAME] [--volume D:]

`--volume` ("D:") marks the journal of a volume other than the Windows one, as mft_parser.py's does: records
carry data.volume, and --mft-jsonl must be that volume's $MFT output (file references are per volume).
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Iterator, Optional

log = logging.getLogger("usnjrnl_parser")
SOURCE_TOOL = "usnjrnl_parser.py (adapted from usnparser/Adam Witt)"

_REASONS = {
    0x1: "DATA_OVERWRITE", 0x2: "DATA_EXTEND", 0x4: "DATA_TRUNCATION",
    0x10: "NAMED_DATA_OVERWRITE", 0x20: "NAMED_DATA_EXTEND", 0x40: "NAMED_DATA_TRUNCATION",
    0x100: "FILE_CREATE", 0x200: "FILE_DELETE", 0x400: "EA_CHANGE", 0x800: "SECURITY_CHANGE",
    0x1000: "RENAME_OLD_NAME", 0x2000: "RENAME_NEW_NAME", 0x4000: "INDEXABLE_CHANGE",
    0x8000: "BASIC_INFO_CHANGE", 0x10000: "HARD_LINK_CHANGE", 0x20000: "COMPRESSION_CHANGE",
    0x40000: "ENCRYPTION_CHANGE", 0x80000: "OBJECT_ID_CHANGE", 0x100000: "REPARSE_POINT_CHANGE",
    0x200000: "STREAM_CHANGE", 0x400000: "TRANSACTED_CHANGE", 0x800000: "INTEGRITY_CHANGE",
    0x80000000: "CLOSE",
}  # USN_REASON_*: Microsoft's USN_RECORD_V2 Reason list, dissect.ntfs c_ntfs.py USN_REASON
_ATTRIBUTES = {
    0x1: "READONLY", 0x2: "HIDDEN", 0x4: "SYSTEM", 0x10: "DIRECTORY", 0x20: "ARCHIVE",
    0x40: "DEVICE", 0x80: "NORMAL", 0x100: "TEMPORARY", 0x200: "SPARSE_FILE",
    0x400: "REPARSE_POINT", 0x800: "COMPRESSED", 0x1000: "OFFLINE",
    0x2000: "NOT_CONTENT_INDEXED", 0x4000: "ENCRYPTED", 0x8000: "INTEGRITY_STREAM",
    0x10000: "VIRTUAL", 0x20000: "NO_SCRUB_DATA",
}

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_RECORD_HEADER_FORMAT = "<2H4Q4I2H"
_RECORD_HEADER_SIZE = struct.calcsize(_RECORD_HEADER_FORMAT)


def _filetime_to_iso(filetime: int) -> Optional[str]:
    if not filetime:
        return None
    try:
        from datetime import timedelta
        return (_FILETIME_EPOCH + timedelta(microseconds=filetime / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _decode_flags(flag_map: dict, value: int) -> str:
    """Named bits, then any bit without a name as hex (0x01000000): never dropped."""
    names = [name for bit, name in flag_map.items() if bit & value]
    unknown = value & ~sum(flag_map)
    names += [f"0x{1 << b:08X}" for b in range(32) if unknown >> b & 1]
    return " ".join(names)


def _split_file_reference(raw: int) -> tuple[int, int]:
    """8-byte file reference -> (entry number: low 48 bits, sequence: high 16 bits)."""
    sequence_number = (raw >> 48) & 0xFFFF
    entry_number = raw & 0xFFFFFFFFFFFF
    return sequence_number, entry_number


def _find_first_record(infile: BinaryIO) -> int:
    """Skip leading null padding to the first record."""
    while True:
        chunk = infile.read(65536)
        if not chunk:
            return infile.tell()
        stripped = chunk.lstrip(b"\x00")
        if stripped:
            return infile.tell() - len(stripped)


def _find_next_record_offset(infile: BinaryIO, journal_size: int) -> Optional[int]:
    """Offset of the next record, skipping padding; None at the end of the journal."""
    while True:
        length_bytes = infile.read(4)
        if len(length_bytes) < 4:
            return None
        record_length = struct.unpack("<I", length_bytes)[0]
        if record_length:
            infile.seek(-4, 1)
            return infile.tell() + record_length
        if infile.tell() >= journal_size:
            return None


def new_stats() -> dict:
    return {
        "ok": False, "records_parsed": 0, "records_failed": 0,
        "paths_resolved": 0, "paths_stale_parent": 0,
    }


def parse_records(
    fh: BinaryIO,
    mft_lookup: Optional[dict[tuple[int, int], str]] = None,
) -> tuple[list[dict], dict]:
    """Parse every USN record from an open file handle -> (records, stats).
    `mft_lookup`: {(entry, sequence): full_path}, from build_mft_lookup().
    """
    stats = new_stats()
    records = list(iter_parse(fh, mft_lookup=mft_lookup, stats=stats))
    return records, stats


def iter_parse(
    fh: BinaryIO,
    mft_lookup: Optional[dict[tuple[int, int], str]] = None,
    stats: Optional[dict] = None,
    computer_name: Optional[str] = None,
    source_path: Optional[str] = None,
    volume: Optional[str] = None,
) -> Iterator[dict]:
    """parse_records()'s records one at a time: a large $J holds millions (a 670 MB one was killed by the
    OOM killer as a list). `stats` (new_stats()) is complete once the iterator is exhausted."""
    stats = stats if stats is not None else new_stats()
    mft_lookup = mft_lookup or {}
    entry_to_current_seq: dict[int, int] = {entry: seq for entry, seq in mft_lookup.keys()}

    try:
        fh.seek(0, 2)
        journal_size = fh.tell()
        fh.seek(0)
    except OSError as exc:
        log.warning("Could not determine journal size: %s", exc)
        return

    try:
        fh.seek(_find_first_record(fh))
    except OSError as exc:
        log.warning("Could not locate the first USN record: %s", exc)
        return

    while True:
        next_offset = _find_next_record_offset(fh, journal_size)
        if next_offset is None:
            break

        try:
            record_length_bytes = fh.read(4)
            if len(record_length_bytes) < 4:
                break
            header_bytes = fh.read(_RECORD_HEADER_SIZE)
            if len(header_bytes) < _RECORD_HEADER_SIZE:
                break
            header = struct.unpack(_RECORD_HEADER_FORMAT, header_bytes)
        except struct.error as exc:
            log.warning("Could not unpack a USN record header: %s", exc)
            stats["records_failed"] += 1
            fh.seek(next_offset)
            continue

        (
            _major_version, _minor_version, file_reference_number, parent_file_reference_number,
            usn, raw_timestamp, reason, source_info, security_id, file_attributes,
            filename_length, _filename_offset,
        ) = header

        try:
            filename_bytes = fh.read(filename_length)
            filename = filename_bytes.decode("utf-16-le", errors="replace")
        except (OSError, UnicodeDecodeError) as exc:
            log.warning("Could not read filename for a USN record: %s", exc)
            filename = None

        mft_seq, mft_entry = _split_file_reference(file_reference_number)
        parent_mft_seq, parent_mft_entry = _split_file_reference(parent_file_reference_number)

        resolved_full_path = None
        if filename and (parent_mft_entry, parent_mft_seq) in mft_lookup:
            parent_path = mft_lookup[(parent_mft_entry, parent_mft_seq)]
            resolved_full_path = f"{parent_path.rstrip(chr(92))}\\{filename}"
            stats["paths_resolved"] += 1
        elif filename and parent_mft_entry in entry_to_current_seq:  # parent slot reused since this record
            stats["paths_stale_parent"] += 1

        timestamp_iso = _filetime_to_iso(raw_timestamp)
        record = {
            "timestamp": timestamp_iso,
            "timestamp_desc": "Metadata Modification Time" if timestamp_iso else None,
            "kind": "event",
            "artifact_type": "usnjrnl_record",
            "computer_name": computer_name,
            "user": None,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": {
                "usn": usn,
                "filename": filename,
                "full_path": resolved_full_path,
                "full_path_resolved": resolved_full_path is not None,
                **({"volume": volume} if volume else {}),
                "reason": _decode_flags(_REASONS, reason),
                "file_attributes": _decode_flags(_ATTRIBUTES, file_attributes),
                "source_info": source_info,
                "security_id": security_id,
                "mft_entry_number": mft_entry,
                "mft_sequence_number": mft_seq,
                "parent_mft_entry_number": parent_mft_entry,
                "parent_mft_sequence_number": parent_mft_seq,
            },
        }
        stats["records_parsed"] += 1
        fh.seek(next_offset)
        yield record

    stats["ok"] = True


def build_mft_lookup(mft_records) -> dict[tuple[int, int], str]:
    """mft_parser records (any iterable) -> {(entry_id, sequence): full_path}."""
    lookup: dict[tuple[int, int], str] = {}
    for rec in mft_records:
        add_to_mft_lookup(lookup, rec)
    return lookup


def add_to_mft_lookup(lookup: dict, rec: dict) -> None:
    """One mft_parser record into build_mft_lookup()'s {(entry_id, sequence): full_path}."""
    entry_id = rec.get("data", {}).get("entry_id")
    sequence = rec.get("data", {}).get("sequence")
    full_path = rec.get("data", {}).get("full_path")
    if entry_id is not None and sequence is not None and full_path:
        lookup[(entry_id, sequence)] = full_path


def run(
    usnjrnl_path: Path,
    computer_name: Optional[str] = None,
    mft_lookup: Optional[dict[tuple[int, int], str]] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse a $J file (a pathlib.Path or a dissect virtual path). Never raises."""
    stats = new_stats()
    records = list(iter_records(usnjrnl_path, computer_name=computer_name, mft_lookup=mft_lookup,
                                evidence_paths=evidence_paths, stats=stats))
    return records, stats


def iter_records(
    usnjrnl_path: Path,
    computer_name: Optional[str] = None,
    mft_lookup: Optional[dict[tuple[int, int], str]] = None,
    evidence_paths: Optional[dict] = None,
    stats: Optional[dict] = None,
    volume: Optional[str] = None,
) -> Iterator[dict]:
    """run()'s records one at a time; `stats` (new_stats()) is complete once the iterator is exhausted
    (ok stays False if the file can't be opened)."""
    stats = stats if stats is not None else new_stats()
    try:
        fh = usnjrnl_path.open("rb")
    except OSError as exc:
        log.warning("Could not open %s: %s", usnjrnl_path, exc)
        return
    source_path = (evidence_paths or {}).get(str(usnjrnl_path), str(usnjrnl_path))
    try:
        yield from iter_parse(fh, mft_lookup=mft_lookup, stats=stats, computer_name=computer_name,
                              source_path=source_path, volume=volume)
    finally:
        fh.close()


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
    parser = argparse.ArgumentParser(description="Parse a USN Journal ($J) file.")
    parser.add_argument("usnjrnl_file", type=Path)
    parser.add_argument("--mft-jsonl", type=Path, default=None, help="Path to this project's own mft.jsonl output, for full path resolution")
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("--volume", default=None, help="Drive letter (D:) of a volume other than the Windows one.")
    args = parser.parse_args()
    volume = args.volume.strip().rstrip("\\").upper() if args.volume else None
    if volume and not re.fullmatch(r"[A-Z]:", volume):
        parser.error("--volume takes a drive letter, e.g. D:")

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)

    mft_lookup = None
    if args.mft_jsonl:
        with open(args.mft_jsonl) as mft_in:
            mft_lookup = build_mft_lookup(json.loads(line) for line in mft_in if line.strip())

    stats = new_stats()
    records = iter_records(args.usnjrnl_file, computer_name=args.comp_name, mft_lookup=mft_lookup, stats=stats,
                           volume=volume)
    if args.format != "jsonl":  # json and csv need every record first
        records = list(records)
    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("$UsnJrnl:$J could not be parsed")
    if stats["records_failed"]:
        problems.append(f"{stats['records_failed']} USN record(s) could not be parsed")
    _summarize(stats["records_parsed"], problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
