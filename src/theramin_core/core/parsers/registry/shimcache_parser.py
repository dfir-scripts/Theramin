#!/usr/bin/env python3
r"""
shimcache_parser.py -- AppCompatCache ("Shimcache") from a SYSTEM hive,
Windows 7/2008 R2, Windows 8.1/2012 R2 and Windows 10/11.

Decodes SYSTEM\ControlSet00N\Control\Session Manager\AppCompatCache\
AppCompatCache. Any other layout (Windows 8.0 "00ts", Vista/2008, 2003, XP)
is reported and not parsed.

Runs as a standalone script, installed as th_shimcache_parser.py.

Credits:
  - Entry layout from Velociraptor's AppCompatCache artifact,
    github.com/Velocidex/velociraptor (Apache 2.0).
  - Entry walking and the "10ts" stop condition from Eric Zimmerman's
    AppCompatCacheParser (Windows10.cs, MIT).
  - Data as tag/size/value records, executed = a tag 0x100 record, machine
    type in tags 0x800/0x2000: AppCompatCacheParser 2026.10 (Windows10.cs
    DataTags/HasTag).
  - Windows 8.1 entry layout, entry walking by Size and executed = insertion
    flag 0x2: AppCompatCacheParser (Windows8x.cs, AppCompatCache.cs InsertFlag,
    MIT); the same layout as dissect.target's shimcache.py (WIN81_ENTRY_DATA).
  - Windows 7/2008 R2 (magic 0xBADC0FEE): Mandiant's ShimCacheParser.py (Andrew Davis, Apache 2.0, as carried
    by regipy: CacheEntryNt6, read_nt6_entries, the 32/64-bit test, executed = insert flags & CSRSS_FLAG 0x2),
    the same 64-bit layout as dissect.target's shimcache.py (NT61_64_ENTRY). Checked against both on two real
    Windows 7 x64 SYSTEM hives (TESTRD-05, TESTRD-06, 2026-11-14).
  - Compared with RegRipper's appcompatcache.pl/shimcache.pl; timestamp_desc
    from Plaso's timeliner.yaml. position is the entry's order in the value
    (AppCompatCacheParser's CacheEntryPosition).
  - Hive access via python-registry, Willi Ballenthin (pip install python-registry).

Windows 10/11 entry layout (back to back from HeaderSize):
    Signature "10ts"  4 bytes
    unknown           4 bytes
    Size              uint32  (not used to advance)
    PathSize          uint16
    Path              PathSize bytes, UTF-16LE
    LastModified      FILETIME
    DataSize          uint32
    Data              DataSize bytes: records of tag uint32, size uint32,
                      value (size bytes, padded to 4); tag 0x100 = executed

Windows 8.1/2012 R2 layout (first uint32 128, entries from offset 128):
    Signature "10ts"  4 bytes
    unknown           4 bytes (CRC32 of the next Size bytes)
    Size              uint32  (bytes after these 12; used to advance)
    PathSize          uint16
    Path              PathSize bytes, UTF-16LE
    PackageSize       uint16
    Package           PackageSize bytes, UTF-16LE
    InsertionFlags    uint32  (0x2 = executed)
    ShimFlags         uint32
    LastModified      FILETIME
    DataSize          uint32
    Data              DataSize bytes

Windows 7/2008 R2 layout (magic 0xBADC0FEE, a table of fixed-size entries from offset 128; each path is
elsewhere in the value, at the entry's PathOffset from the value's start):
    Magic             uint32  0xBADC0FEE
    NumEntries        uint32
    (to offset 128)
    entry, 64-bit (48 bytes): Length uint16, MaximumLength uint16, padding 4, PathOffset uint64,
                              LastModified FILETIME, InsertFlags uint32 (0x2 = executed), ShimFlags uint32,
                              DataSize uint64, DataOffset uint64
    entry, 32-bit (32 bytes): Length uint16, MaximumLength uint16, PathOffset uint32,
                              LastModified FILETIME, InsertFlags uint32, ShimFlags uint32,
                              DataSize uint32, DataOffset uint32
    64-bit when the first entry's MaximumLength is Length + 2 and the 4 bytes after them are 0 (a 64-bit
    PathOffset's padding); else 32-bit.

Usage:
    shimcache_parser.py SYSTEM -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from Registry import Registry

log = logging.getLogger("shimcache_parser")
SOURCE_TOOL = "shimcache_parser.py (manual struct decode)"

REG_BINARY = 3
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_WIN10_HEADER_SIZES = (48, 52)
_WIN81_HEADER_SIZE = 128
_WIN7_MAGIC = 0xBADC0FEE
_WIN7_HEADER_SIZE = 128
_WIN81_EXECUTED_FLAG = 0x2
_EXECUTED_TAG = 0x100
_MACHINE_TYPE_TAGS = (0x800, 0x2000)


def _filetime_to_iso(raw_8_bytes: bytes) -> Optional[str]:
    if len(raw_8_bytes) < 8:
        return None
    value = int.from_bytes(raw_8_bytes[0:8], byteorder="little", signed=False)
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + __import__("datetime").timedelta(microseconds=value / 10)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (OverflowError, OSError, ValueError):
        return None


def _data_tags(data: bytes) -> list[tuple[int, bytes]]:
    """(tag, value) records of an entry's Data, stopping at the first that doesn't fit."""
    tags, i = [], 0
    while i + 8 <= len(data):
        tag, size = struct.unpack_from("<II", data, i)
        if i + 8 + size > len(data):
            break
        tags.append((tag, data[i + 8:i + 8 + size]))
        i += 8 + ((size + 3) & ~3)
    return tags


def _decode_entries(blob: bytes, header_size: int) -> list[dict]:
    """Walk the entries field by field from `header_size`; stop at the first non-"10ts" signature."""
    entries: list[dict] = []
    offset = header_size

    while offset + 4 <= len(blob):
        try:
            signature = blob[offset:offset + 4].decode("ascii", errors="replace")
        except (UnicodeDecodeError, IndexError):
            break
        if signature != "10ts":
            break
        offset += 4

        if offset + 4 > len(blob):
            break
        offset += 4  # unknown

        try:
            entry_size_field = struct.unpack_from("<I", blob, offset)[0]
            offset += 4

            path_size = struct.unpack_from("<H", blob, offset)[0]
            offset += 2

            if offset + path_size > len(blob):
                break
            path = blob[offset:offset + path_size].decode("utf-16-le", errors="replace")
            offset += path_size

            if offset + 8 > len(blob):
                break
            last_mod_raw = blob[offset:offset + 8]
            offset += 8

            if offset + 4 > len(blob):
                break
            data_size = struct.unpack_from("<I", blob, offset)[0]
            offset += 4

            if offset + data_size > len(blob):
                break
            data = blob[offset:offset + data_size]
            offset += data_size
        except (struct.error, IndexError) as exc:
            log.warning("Could not decode a Shimcache entry at offset %d: %s", offset, exc)
            break

        tags = _data_tags(data)
        by_tag = {t: v for t, v in reversed(tags)}
        # 0x2000 can hold two (0x8664 then 0x14C on cmd.exe, regsvr32.exe, ...); the first matches 0x800.
        machine = next((int.from_bytes(by_tag[t][:2], "little") for t in _MACHINE_TYPE_TAGS if len(by_tag.get(t, b"")) >= 2), None)
        entries.append({
            "path": path,
            "last_modified": _filetime_to_iso(last_mod_raw),
            "entry_size_field": entry_size_field,
            "executed": any(t == _EXECUTED_TAG for t, _ in tags),
            "machine_type": f"0x{machine:X}" if machine is not None else None,
            "data_tags": [f"0x{t:X}" for t, _ in tags],
        })

    return entries


def _decode_entries_win81(blob: bytes) -> list[dict]:
    """Walk Windows 8.1 entries from offset 128 by each entry's Size; stop at the
    first non-"10ts" signature or an entry whose fields run past its Size."""
    entries: list[dict] = []
    offset = _WIN81_HEADER_SIZE

    while offset + 12 <= len(blob) and blob[offset:offset + 4] == b"10ts":
        entry_size = struct.unpack_from("<I", blob, offset + 8)[0]
        end = offset + 12 + entry_size
        if end > len(blob):
            log.warning("Shimcache entry at offset %d runs past the end of the value", offset)
            break
        try:
            i = offset + 12
            path_size = struct.unpack_from("<H", blob, i)[0]
            i += 2
            if i + path_size > end:
                raise ValueError(f"path size {path_size} is past the end of the entry")
            path = blob[i:i + path_size].decode("utf-16-le", errors="replace")
            i += path_size
            package_size = struct.unpack_from("<H", blob, i)[0]
            i += 2
            if i + package_size + 20 > end:
                raise ValueError(f"package size {package_size} is past the end of the entry")
            package = blob[i:i + package_size].decode("utf-16-le", errors="replace")
            i += package_size
            insertion_flags, shim_flags = struct.unpack_from("<II", blob, i)
            last_mod_raw = blob[i + 8:i + 16]
            data_size = struct.unpack_from("<I", blob, i + 16)[0]
            i += 20
            if i + data_size > end:
                raise ValueError(f"data size {data_size} is past the end of the entry")
            data = blob[i:i + data_size]
        except (struct.error, ValueError) as exc:
            log.warning("Could not decode a Shimcache entry at offset %d: %s", offset, exc)
            break

        entries.append({
            "path": path,
            "last_modified": _filetime_to_iso(last_mod_raw),
            "entry_size_field": entry_size,
            "executed": bool(insertion_flags & _WIN81_EXECUTED_FLAG),
            "package": package or None,
            "insertion_flags": f"0x{insertion_flags:X}",
            "shim_flags": f"0x{shim_flags:X}",
            "data_size": data_size,
            "data": data.hex() if data else None,
        })
        offset = end

    return entries


def _decode_entries_win7(blob: bytes) -> tuple[list[dict], str]:
    """Windows 7/2008 R2 entries: NumEntries fixed-size entries from offset 128, each pointing at its path."""
    count = struct.unpack_from("<I", blob, 4)[0]
    first = _WIN7_HEADER_SIZE
    is_64 = len(blob) >= first + 8 and struct.unpack_from("<H", blob, first + 2)[0] - struct.unpack_from("<H", blob, first)[0] == 2 \
        and struct.unpack_from("<I", blob, first + 4)[0] == 0
    size, fmt = (48, "<HH4xQQIIQQ") if is_64 else (32, "<HHIQIIII")
    entries: list[dict] = []
    for n in range(count):
        offset = first + n * size
        if offset + size > len(blob):
            log.warning("Shimcache: %d entries announced, the value holds %d", count, n)
            break
        length, _maxlen, path_offset, last_mod, insert_flags, shim_flags, data_size, data_offset = \
            struct.unpack_from(fmt, blob, offset)
        if path_offset + length > len(blob):
            log.warning("Shimcache entry %d: its path (offset %d, %d bytes) is past the end of the value", n, path_offset, length)
            continue
        data = blob[data_offset:data_offset + data_size] if data_size and data_offset + data_size <= len(blob) else b""
        nt_path = blob[path_offset:path_offset + length].decode("utf-16-le", errors="replace")
        # Windows 7 keeps the NT form (\??\C:\Windows\...); path is the drive form, as Windows 8.1/10 entries
        # and every page and query reading Shimcache expect
        path = nt_path[4:] if nt_path.startswith("\\??\\") else nt_path
        entries.append({
            "path": path,
            **({"nt_path": nt_path} if path != nt_path else {}),
            "last_modified": _filetime_to_iso(last_mod.to_bytes(8, "little")),
            "executed": bool(insert_flags & _WIN81_EXECUTED_FLAG),
            "insertion_flags": f"0x{insert_flags:X}",
            "shim_flags": f"0x{shim_flags:X}",
            "data_size": data_size,
            "data": data.hex() if data else None,
        })
    return entries, "windows_7_x64" if is_64 else "windows_7_x86"


def parse_hive(
    system_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse AppCompatCache from a SYSTEM hive. Never raises; stats["ok"] is False
    (with stats["reason"]) on failure or an unsupported layout.
    `system_hive_path` may be a pathlib.Path or a dissect virtual path."""
    stats = {"ok": False, "entries_parsed": 0}
    source_path = (evidence_paths or {}).get(str(system_hive_path), str(system_hive_path))
    try:
        fh = system_hive_path.open("rb")
        registry = Registry.Registry(fh)
    except Exception as exc:  # noqa: BLE001 -- a malformed hive raises struct.error, among others
        log.warning("Could not open %s: %s: %s", system_hive_path, type(exc).__name__, exc)
        return [], stats

    try:
        select = registry.open("Select")
        current = select.value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return [], stats

    key_path = f"ControlSet{current:03d}\\Control\\Session Manager\\AppCompatCache"
    try:
        acc_key = registry.open(key_path)
        value = acc_key.value("AppCompatCache")
        if value.value_type() != REG_BINARY:
            stats["reason"] = "AppCompatCache value is not REG_BINARY"
            return [], stats
        blob = value.raw_data()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        stats["reason"] = f"AppCompatCache key/value not found: {exc}"
        log.warning(stats["reason"])
        return [], stats

    if len(blob) < 4:
        stats["reason"] = "AppCompatCache value too short to contain a header"
        return [], stats

    header_size = struct.unpack_from("<I", blob, 0)[0]
    win81 = header_size == _WIN81_HEADER_SIZE and blob[128:132] == b"10ts"
    win7 = header_size == _WIN7_MAGIC and len(blob) >= _WIN7_HEADER_SIZE
    if header_size not in _WIN10_HEADER_SIZES and not win81 and not win7:
        if header_size == _WIN81_HEADER_SIZE and blob[128:132] == b"00ts":
            older = "the Windows 8.0/2012 layout (\"00ts\")"
        else:
            older = {0xBADC0FFE: "the Vista/2008/2003 layout (0xBADC0FFE)", 0xDEADBEEF: "the XP layout (0xDEADBEEF)"}.get(
                header_size, f"HeaderSize/magic 0x{header_size:X}")
        stats["reason"] = (
            f"{older} doesn't match the Windows 7, 8.1 or 10/11 layout -- "
            "out of scope for this parser (see module docstring)"
        )
        log.warning(stats["reason"])
        return [], stats
    stats["format"] = "windows_8.1" if win81 else "windows_7" if win7 else "windows_10"

    try:
        key_last_write = acc_key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read the AppCompatCache key time: %s", exc)
        key_last_write = None

    if win7:
        entries, stats["format"] = _decode_entries_win7(blob)
    else:
        entries = _decode_entries_win81(blob) if win81 else _decode_entries(blob, header_size)
    records: list[dict] = []
    for position, entry in enumerate(entries):
        records.append({
            "timestamp": entry["last_modified"],
            "timestamp_desc": "File Last Modification Time" if entry["last_modified"] else None,
            "kind": "event",
            "artifact_type": "shimcache",
            "computer_name": computer_name,
            "user": None,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": {"key_path": key_path, **entry, "position": position, "key_last_write_time": key_last_write},
        })
    stats["entries_parsed"] = len(records)
    stats["ok"] = True
    return records, stats


def run(
    system_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    return parse_hive(system_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)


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
    parser = argparse.ArgumentParser(description="Parse Shimcache/AppCompatCache (Windows 8.1, 10/11) from a SYSTEM hive.")
    parser.add_argument("system_hive", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.system_hive, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append(f"SYSTEM hive could not be parsed: {stats['reason']}" if stats.get("reason") else "SYSTEM hive could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
