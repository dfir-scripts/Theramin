#!/usr/bin/env python3
r"""
jumplist_parser.py -- Jump Lists: AutomaticDestinations-ms (OLE) and CustomDestinations-ms (flat).

Runs as a standalone script, installed as th_jumplist_parser.py.

Records: one jumplist_entry per entry -- an event at its DestList time
(AutomaticDestinations), config with no time (CustomDestinations, which
records none) -- and one jumplist_event per target time in the entry's
embedded LNK header (Plaso's windows:lnk:link wording).

Credits:
  - Layouts per libyal/dtformats "Jump lists format" (Joachim Metz) and
    Eric Zimmerman's JumpList library (github.com/EricZimmerman/JumpList,
    behind JLECmd), including the version > 1 SPS block and the
    CustomDestinations footer search.
  - Embedded LNK blobs via LnkParse3; OLE via olefile.
  - _normalize is copied from this project's lnk2j.py.

AutomaticDestinations: DestList stream (32-byte header, then entries);
every other stream, named by EntryNumber in hex, is an LNK blob.
  DestList entry, version 1: ... LastModified FILETIME @100, PinStatus @108,
    PathSize @112, UTF-16LE path @114; next entry at 114 + PathSize*2.
  DestList entry, version > 1: PathSize @128, path @130, then int32 SpsSize;
    next entry at 130 + PathSize*2 + 4 + SpsSize. SPS content is not decoded.
CustomDestinations: chunks end at footer AB FB BF BA; each chunk's LNK
blobs start at the 20-byte MS-SHLLINK header signature. The footer bytes
can occur by chance inside LNK data (same as JLECmd), which can garble a
category_name; the LNK entries themselves are unaffected.

Usage:
    jumplist_parser.py <file or dir> -o out.jsonl [--format jsonl|json|csv] [--csv-output out.csv] [--comp-name NAME] [-v]
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
import re
import warnings
import uuid
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from typing import Iterator, Optional

try:
    from theramin_core.core.parsers.walk import walk_files
except ImportError:  # a standalone copy of this file: without the package, Path.rglob as before (an unreadable
    def walk_files(root, keep=None, skipped=None, logger=None):  # folder or file then stops it, as it used to)
        return iter([p for p in sorted(root.rglob("*")) if p.is_file() and (keep is None or keep(p))])

try:
    import olefile
except ImportError:
    sys.exit("Missing dependency: olefile. Install it with:\n    pip install olefile --break-system-packages")

try:
    from LnkParse3.lnk_file import LnkFile
except ImportError:
    sys.exit(
        "Missing dependency: LnkParse3. Install it with:\n"
        "    pip install LnkParse3 --break-system-packages"
    )


log = logging.getLogger("jumplist_parser")
SOURCE_TOOL = "jumplist_parser.py (olefile + LnkParse3, verified against dtformats + EricZimmerman/JumpList)"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_LNK_HEADER_SIGNATURE = bytes([
    0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
])
_CUSTOM_DEST_FOOTER = bytes([0xAB, 0xFB, 0xBF, 0xBA])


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


def _guid_str(raw_16_bytes: bytes) -> Optional[str]:
    if len(raw_16_bytes) != 16:
        return None
    try:
        return str(uuid.UUID(bytes_le=raw_16_bytes))
    except ValueError:
        return None


def _decode_destlist_header(blob: bytes) -> Optional[dict]:
    """32-byte DestList header."""
    if len(blob) < 32:
        return None
    version, num_entries, num_pinned, _unk_counter, last_entry_num, _unk1, last_rev, _unk2 = (
        struct.unpack_from("<iiifiiii", blob, 0)
    )
    return {
        "version": version,
        "number_of_entries": num_entries,
        "number_of_pinned_entries": num_pinned,
        "last_entry_number": last_entry_num,
        "last_revision_number": last_rev,
    }


def _decode_one_destlist_entry(entry_bytes: bytes, version: int, mru_position: int, sps_size: int = 0) -> dict:
    """One DestList entry at `offset` -> (entry, next offset)."""
    checksum = struct.unpack_from("<q", entry_bytes, 0)[0]
    volume_droid = _guid_str(entry_bytes[8:24])
    file_droid = _guid_str(entry_bytes[24:40])
    volume_birth_droid = _guid_str(entry_bytes[40:56])
    file_birth_droid = _guid_str(entry_bytes[56:72])

    hostname_raw = entry_bytes[72:88]
    if hostname_raw[1:2] == b"\x00":
        hostname = hostname_raw.decode("utf-16-le", errors="replace").split("\x00")[0]
    else:
        hostname = hostname_raw.decode("ascii", errors="replace").split("\x00")[0]

    entry_number = struct.unpack_from("<i", entry_bytes, 88)[0]
    last_modified = _filetime_to_iso(entry_bytes[100:108])
    pin_status = struct.unpack_from("<i", entry_bytes, 108)[0]

    interaction_count = None
    if version == 1:
        path_size = struct.unpack_from("<h", entry_bytes, 112)[0]
        path = entry_bytes[114:114 + path_size * 2].decode("utf-16-le", errors="replace")
    else:
        interaction_count = struct.unpack_from("<i", entry_bytes, 116)[0]
        path_size = struct.unpack_from("<h", entry_bytes, 128)[0]
        path = entry_bytes[130:130 + path_size * 2].decode("utf-16-le", errors="replace")

    return {
        "mru_position": mru_position,
        "entry_number": entry_number,
        "entry_number_hex": format(entry_number, "X"),
        "checksum": checksum,
        "path": path,
        "last_modified": last_modified,
        "pinned": pin_status != -1,
        "interaction_count": interaction_count,
        "hostname": hostname,
        "volume_droid": volume_droid,
        "file_droid": file_droid,
        "volume_birth_droid": volume_birth_droid,
        "file_birth_droid": file_birth_droid,
        "has_property_store": sps_size > 0,
    }


def _decode_destlist_entries(blob: bytes, header: dict) -> list[dict]:
    entries: list[dict] = []
    version = header["version"]
    n = len(blob)
    index = 32
    mru_position = 0

    if version == 1:
        while index < n and len(entries) < header["number_of_entries"]:
            if index + 114 > n:
                break
            path_size = struct.unpack_from("<h", blob, index + 112)[0]
            if path_size < 0:
                break
            entry_size = 114 + path_size * 2
            if index + entry_size > n:
                break
            entries.append(_decode_one_destlist_entry(blob[index:index + entry_size], version, mru_position))
            index += entry_size
            mru_position += 1
    else:
        while index < n:
            if index + 130 > n:
                break
            path_size = struct.unpack_from("<h", blob, index + 128)[0]
            if path_size < 0:
                break
            entry_size = 130 + path_size * 2
            if index + entry_size + 4 > n:
                break
            sps_size = struct.unpack_from("<i", blob, index + entry_size)[0]
            if sps_size < 0 or index + entry_size + 4 + sps_size > n:
                break
            total = entry_size + sps_size
            entries.append(
                _decode_one_destlist_entry(blob[index:index + total], version, mru_position, sps_size)
            )
            index += entry_size + sps_size + 4
            mru_position += 1

    return entries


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


def _parse_embedded_lnk(raw_bytes: bytes, label: str) -> Optional[dict]:
    try:
        lnk = LnkFile(BytesIO(raw_bytes))
        return _normalize(lnk.get_json())
    except Exception as exc:  # noqa: BLE001
        reason = _unreadable_reason(raw_bytes)
        if reason:
            log.warning("Could not parse embedded LNK (%s): %s", label, reason)
        else:
            log.warning("Could not parse embedded LNK (%s): %s: %s", label, type(exc).__name__, exc)
        return None


def parse_automatic_destination(
    path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse one *.automaticDestinations-ms file."""
    stats = {"ok": False, "entries_parsed": 0}
    source_path = (evidence_paths or {}).get(str(path), str(path))
    try:
        with path.open("rb") as fh:
            raw = fh.read()
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read %s: %s: %s", path, type(exc).__name__, exc)
        return [], stats

    try:
        ole = olefile.OleFileIO(BytesIO(raw))
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not open %s as an OLE compound file: %s: %s", path, type(exc).__name__, exc)
        return [], stats

    streams = ole.listdir(streams=True, storages=False)
    stream_by_lower_name = {s[0].lower(): s for s in streams if len(s) == 1}

    destlist_stream = stream_by_lower_name.get("destlist")
    if destlist_stream is None:
        stats["ok"] = True
        stats["entries_parsed"] = 0
        stats["reason"] = "No DestList stream (empty jump list)"
        ole.close()
        return [], stats

    destlist_bytes = ole.openstream(destlist_stream).read()
    header = _decode_destlist_header(destlist_bytes)
    if header is None:
        stats["ok"] = True
        stats["entries_parsed"] = 0
        stats["reason"] = "DestList stream present but empty (empty jump list)"
        ole.close()
        return [], stats

    dest_entries = _decode_destlist_entries(destlist_bytes, header)
    app_id = path.stem

    records: list[dict] = []
    for entry in dest_entries:
        lnk_stream = stream_by_lower_name.get(entry["entry_number_hex"].lower())
        lnk_data = None
        if lnk_stream is not None:
            lnk_bytes = ole.openstream(lnk_stream).read()
            lnk_data = _parse_embedded_lnk(lnk_bytes, f"{path}!{entry['entry_number_hex']}")

        record_data = {**entry, "jumplist_type": "automatic", "app_id": app_id, "lnk": lnk_data}
        records.append({
            "timestamp": entry["last_modified"],
            "timestamp_desc": "Content Modification Time" if entry["last_modified"] else None,
            "kind": "event",
            "artifact_type": "jumplist_entry",
            "computer_name": computer_name,
            "user": None,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": record_data,
        })

    ole.close()
    stats["ok"] = True
    stats["entries_parsed"] = len(records)
    stats["destlist_version"] = header["version"]
    stats["destlist_entries_expected"] = header["number_of_entries"]
    return records, stats


def _find_all(haystack: bytes, needle: bytes) -> list[int]:
    offsets = []
    start = 0
    while True:
        idx = haystack.find(needle, start)
        if idx == -1:
            break
        offsets.append(idx)
        start = idx + 1
    return offsets


def parse_custom_destination(
    path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse one *.customDestinations-ms file."""
    stats = {"ok": False, "entries_parsed": 0}
    source_path = (evidence_paths or {}).get(str(path), str(path))
    try:
        with path.open("rb") as fh:
            raw = fh.read()
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read %s: %s: %s", path, type(exc).__name__, exc)
        return [], stats

    if len(raw) <= 24:
        stats["ok"] = True
        stats["reason"] = "Empty custom destinations jump list (<=24 bytes)"
        return [], stats
    if raw[-4:] != _CUSTOM_DEST_FOOTER:
        stats["reason"] = "Missing the trailing footer signature -- not a valid CustomDestinations file"
        return [], stats

    footer_offsets = _find_all(raw, _CUSTOM_DEST_FOOTER)
    app_id = path.stem

    records: list[dict] = []
    chunk_start = 0
    for footer_offset in footer_offsets:
        chunk_abs_start = chunk_start
        chunk_end = footer_offset + len(_CUSTOM_DEST_FOOTER)
        chunk = raw[chunk_abs_start:chunk_end]
        chunk_start = chunk_end

        if len(chunk) <= 30:
            continue
        if len(chunk) < 16:
            continue

        header_type = struct.unpack_from("<i", chunk, 12)[0]
        rank = struct.unpack_from("<f", chunk, 4)[0]
        category_name = None
        if header_type == 0 and len(chunk) >= 18:
            name_len = struct.unpack_from("<h", chunk, 16)[0]
            category_name = chunk[18:18 + name_len * 2].decode("utf-16-le", errors="replace")

        lnk_offsets = _find_all(chunk, _LNK_HEADER_SIGNATURE)
        for i, lnk_offset in enumerate(lnk_offsets):
            if i + 1 < len(lnk_offsets):
                end = lnk_offsets[i + 1]
            else:
                end = footer_offset - chunk_abs_start
            lnk_bytes = chunk[lnk_offset:end]
            lnk_data = _parse_embedded_lnk(lnk_bytes, f"{path}!chunk@{chunk_abs_start}+{lnk_offset}")
            if lnk_data is None:
                continue

            record_data = {
                "jumplist_type": "custom",
                "app_id": app_id,
                "category_header_type": header_type,
                "category_name": category_name,
                "rank": rank,
                "lnk": lnk_data,
            }
            records.append({
                "timestamp": None,  # a CustomDestinations entry records no time of its own
                "timestamp_desc": None,
                "kind": "config",
                "artifact_type": "jumplist_entry",
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": record_data,
            })

    stats["ok"] = True
    stats["entries_parsed"] = len(records)
    return records, stats


_TARGET_EVENTS = (
    ("target_created", "creation_time", "Creation Time"),
    ("target_modified", "modified_time", "Content Modification Time"),
    ("target_accessed", "accessed_time", "Last Access Time"),
)


def target_time_events(record: dict) -> list[dict]:
    """One jumplist_event per target time in a jumplist_entry's embedded LNK header."""
    d = record["data"]
    lnk = d.get("lnk") if isinstance(d.get("lnk"), dict) else {}
    header = lnk.get("header") or {}
    target = (lnk.get("link_info") or {}).get("local_base_path") or d.get("path")
    return [
        {
            "timestamp": header[field],
            "timestamp_desc": desc,
            "kind": "event",
            "artifact_type": "jumplist_event",
            "computer_name": record["computer_name"],
            "user": record["user"],
            "source_tool": record["source_tool"],
            "source_path": record["source_path"],
            "data": {
                "event": event,
                "jumplist_type": d.get("jumplist_type"),
                "app_id": d.get("app_id"),
                "entry_number": d.get("entry_number"),
                "target_path": target,
            },
        }
        for event, field, desc in _TARGET_EVENTS
        if header.get(field)
    ]


def iter_jumplist_files(path: Path) -> Iterator[tuple[Path, str]]:
    """Yield *.automaticDestinations-ms / *.customDestinations-ms under `path`."""
    def _kind_of(p: Path) -> Optional[str]:
        suffix = p.suffix.lower()
        if suffix == ".automaticdestinations-ms":
            return "automatic"
        if suffix == ".customdestinations-ms":
            return "custom"
        return None

    if path.is_file():
        kind = _kind_of(path)
        if kind:
            yield path, kind
        return

    if path.is_dir():
        # past a folder or file a damaged image can't give (walk_files: logged, the rest parsed)
        for candidate in walk_files(path, lambda p: _kind_of(p) is not None, logger=log):
            yield candidate, _kind_of(candidate)
        return

    log.error("Path does not exist: %s", path)


def run(
    target: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse every jump list under `target` (a pathlib.Path or a dissect virtual path)."""
    records: list[dict] = []
    stats = {"files_found": 0, "files_parsed": 0, "files_failed": 0, "automatic": 0, "custom": 0}

    for jl_path, kind in iter_jumplist_files(target):
        stats["files_found"] += 1
        if kind == "automatic":
            file_records, file_stats = parse_automatic_destination(
                jl_path, computer_name=computer_name, evidence_paths=evidence_paths,
            )
        else:
            file_records, file_stats = parse_custom_destination(
                jl_path, computer_name=computer_name, evidence_paths=evidence_paths,
            )

        if not file_stats.get("ok"):
            stats["files_failed"] += 1
            continue

        stats["files_parsed"] += 1
        stats[kind] += 1
        for record in file_records:
            records.append(record)
            records.extend(target_time_events(record))

    return records, stats


def _normalize(obj):
    """Recursively turn datetimes in LnkParse3 output into ISO UTC strings."""
    if isinstance(obj, datetime):
        dt = obj if obj.tzinfo else obj.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(obj, dict):
        return {k: _normalize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize(v) for v in obj]
    return obj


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
        description="Parse Windows Jump Lists (AutomaticDestinations-ms / CustomDestinations-ms).",
    )
    parser.add_argument("file_or_directory", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--csv-output", type=Path, default=None,
                        help="Also write CSV to this path from the same parse.")
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    with warnings.catch_warnings(record=True) as caught:
        warnings.filterwarnings("always", module="LnkParse3")  # count every one; other warnings keep their default handling
        records, stats = run(args.file_or_directory, computer_name=args.comp_name)

        out = open(args.output, "w") if args.output else sys.stdout
        try:
            {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
        finally:
            if args.output:
                out.close()
        if args.csv_output:
            with open(args.csv_output, "w", newline="") as csv_out:
                _write_csv(records, csv_out)
    lnk_warnings = _split_lnkparse3_warnings(caught)

    problems = []
    if stats["files_failed"]:
        problems.append(f"{stats['files_failed']} of {stats['files_found']} file(s) could not be parsed")
    _summarize(len(records), problems, args.output or "stdout", args.csv_output,
               note=f"{len(lnk_warnings)} LnkParse3 warning{'s' if len(lnk_warnings) != 1 else ''}" if lnk_warnings else None)
    if stats["files_failed"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
