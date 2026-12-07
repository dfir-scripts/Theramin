#!/usr/bin/env python3
r"""
ccm_rua_parser.py -- CCM_RecentlyUsedApps (SCCM/MECM software metering) records from WMI OBJECTS.DATA.

Runs as a standalone script, installed as th_ccm_rua_parser.py.

Credits:
  - Adapted from CCM_RUA_Finder.py, David Pany (Mandiant/FireEye, 2017),
    via the dfir-scripts/WMI_Forensics Python 3 port. The three regex
    patterns, GUID constants, ignored-needle list and context window
    sizes are kept exactly as the original.
  - LastUsedTime handling (CIM DATETIME, separate time zone offset)
    matches CCM_RUA_Finder.py and Mandiant's flare-wmi
    show_CCM_RecentlyUsedApps.py; format per Microsoft's CIM_DATETIME docs.

Timestamps: timestamp_1/timestamp_2 (full-header records only) are
FILETIME. last_used_time is converted from the CIM DATETIME
yyyymmddHHMMSS.mmmmmmsUUU (local digits, sUUU = minutes from UTC) to UTC;
last_used_time_raw and time_zone_offset are kept. An unzoned or
malformed value gives last_used_time None.

Usage:
    ccm_rua_parser.py OBJECTS.DATA -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import re
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("ccm_rua_parser")
SOURCE_TOOL = "ccm_rua_parser.py (adapted from CCM_RUA_Finder.py, David Pany/Mandiant)"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# From CCM_RUA_Finder.py: CCM_RUA instance header GUIDs (Vista+, XP).
_CCM_RUA_GUID_VISTA = "7C261551B264D35E30A7FA29C75283DAE04BBA71DBE8F5E553F7AD381B406DD8".encode("utf-16le")
_CCM_RUA_GUID_XP = "6FA62F462BEF740F820D72D9250D743C".encode("utf-16le")

_NEEDLE = b"CCM_RecentlyUsedApps"
_CONTEXT_BEFORE = 300   # matches the original's SEEK_REWIND_SIZE
_CONTEXT_AFTER = 1800   # matches the original's BLOCK_READ_SIZE minus the rewind

# Regex patterns from CCM_RUA_Finder.py.
_XML_RE = re.compile(
    rb"<CCM_RecentlyUsedApps><AdditionalProductCodes>"
    rb"(?P<additional_product_codes>.*?)</AdditionalProductCodes>"
    rb"<CompanyName>(?P<company_name>.*?)</CompanyName><ExplorerFileName>"
    rb"(?P<explorer_file_name>.*?)</ExplorerFileName><FileDescription>"
    rb"(?P<file_description>.*?)</FileDescription><FilePropertiesHash>"
    rb"(?P<file_properties_hash>.*?)</FilePropertiesHash><FileSize>"
    rb"(?P<file_size>.*?)</FileSize><FileVersion>(?P<file_version>.*?)"
    rb"</FileVersion><FolderPath>(?P<folder_path>.*?)</FolderPath>"
    rb"<LastUsedTime>(?P<last_used_time>.*?)</LastUsedTime><LastUserName>"
    rb"(?P<last_user_name>.*?)</LastUserName><msiDisplayName>"
    rb"(?P<msi_display_name>.*?)</msiDisplayName><msiPublisher>"
    rb"(?P<msi_publisher>.*?)</msiPublisher><msiVersion>"
    rb"(?P<msi_version>.*?)</msiVersion><OriginalFileName>"
    rb"(?P<original_file_name>.*?)</OriginalFileName><ProductCode>"
    rb"(?P<product_code>.*?)</ProductCode><ProductLanguage>"
    rb"(?P<product_language>.*?)</ProductLanguage><ProductName>"
    rb"(?P<product_name>.*?)</ProductName><ProductVersion>"
    rb"(?P<product_version>.*?)</ProductVersion><SoftwarePropertiesHash>"
    rb"(?P<software_properties_hash>.*?)</SoftwarePropertiesHash>"
    rb"</CCM_RecentlyUsedApps>"
)

_NULLDEL_CARVE_RE = re.compile(
    rb"CCM_RecentlyUsedApps\x00\x00"
    rb"(?P<additional_product_codes>[^\x00]*)\x00\x00"
    rb"(?P<company_name>[^\x00]*)\x00\x00"
    rb"(?P<explorer_file_name>[^\x00]*)\x00\x00"
    rb"(?P<file_description>[^\x00]*)\x00\x00"
    rb"(?P<file_properties_hash>[^\x00]*)\x00\x00"
    rb"(?P<file_version>[^\x00]*)\x00\x00"
    rb"(?P<folder_path>[^\x00]*)\x00\x00"
    rb"(?P<last_used_time>[^\x00]*)\x00\x00"
    rb"(?P<last_user_name>[^\x00]*)\x00\x00"
    rb"(?P<msi_display_name>[^\x00]*)\x00\x00"
    rb"(?P<msi_publisher>[^\x00]*)\x00\x00"
    rb"(?P<msi_version>[^\x00]*)\x00\x00"
    rb"(?P<original_file_name>[^\x00]*)\x00\x00"
    rb"(?P<product_language>[^\x00]*)\x00\x00"
    rb"(?P<product_name>[^\x00]*)\x00\x00"
    rb"(?P<product_version>[^\x00]*)\x00\x00"
    rb"(?P<software_properties_hash>[^\x00]*)"
)

_GUID_ALTERNATION = re.escape(_CCM_RUA_GUID_VISTA) + b"|" + re.escape(_CCM_RUA_GUID_XP)
_NULLDEL_FULL_RE = re.compile(
    rb"(?P<GUID>" + _GUID_ALTERNATION + rb")"
    rb"(?P<rua_header>[\x00-\xFF]{20,250}?)CCM_RecentlyUsedApps\x00\x00"
    rb"(?P<additional_product_codes>[^\x00]*)\x00\x00"
    rb"(?P<company_name>[^\x00]*)\x00\x00"
    rb"(?P<explorer_file_name>[^\x00]*)\x00\x00"
    rb"(?P<file_description>[^\x00]*)\x00\x00"
    rb"(?P<file_properties_hash>[^\x00]*)\x00\x00"
    rb"(?P<file_version>[^\x00]*)\x00\x00"
    rb"(?P<folder_path>[^\x00]*)\x00\x00"
    rb"(?P<last_used_time>[^\x00]*)\x00\x00"
    rb"(?P<last_user_name>[^\x00]*)\x00\x00"
    rb"(?P<msi_display_name>[^\x00]*)\x00\x00"
    rb"(?P<msi_publisher>[^\x00]*)\x00\x00"
    rb"(?P<msi_version>[^\x00]*)\x00\x00"
    rb"(?P<original_file_name>[^\x00]*)\x00\x00"
    rb"(?P<product_language>[^\x00]*)\x00\x00"
    rb"(?P<product_name>[^\x00]*)\x00\x00"
    rb"(?P<product_version>[^\x00]*)\x00\x00"
    rb"(?P<software_properties_hash>[^\x00]*)"
)
_FULL_HEADER_RE = re.compile(
    rb"(?P<GUID>" + _GUID_ALTERNATION + rb")"
    rb"(?P<timestamp_1>[\x00-\xFF]{8})(?P<timestamp_2>[\x00-\xFF]{8})"
    rb"(?P<unused>[\x00-\xFF]{34})(?P<file_size>[\x00-\xFF]{4})"
    rb"(?P<unused2>[\x00-\xFF]{20})(?P<launch_count>[\x00-\xFF]{4})"
)

# From CCM_RUA_Finder.py: known non-record occurrences of the tag.
_IGNORED_NEEDLES = [
    b"CCM_RecentlyUsedApps\x00\x00AdditionalProductCode",
    b"CCM_RecentlyUsedApps\x00\x00\\\\.\\root\\",
    b"CCM_RecentlyUsedApps\x00\x00AAInstProv",
    b"class CCM_RecentlyUsedApps",
    b"instance of InventoryDataItem",
    b"</CCM_RecentlyUsedApps>",
    b'"CCM_RecentlyUsedApps"',
]


def _decode(raw) -> Optional[str]:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


def _filetime_to_iso(raw_8_bytes: bytes) -> Optional[str]:
    if len(raw_8_bytes) < 8:
        return None
    try:
        value = struct.unpack("<Q", raw_8_bytes)[0]
    except struct.error:
        return None
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _last_used_time_to_iso(raw_time: str) -> Optional[str]:
    """CIM DATETIME (yyyymmddHHMMSS.mmmmmmsUUU) -> UTC ISO string. The
    digits are local to the originating time zone; sUUU is its offset
    from UTC in minutes, so UTC = wall clock - offset. None if the
    offset is missing/unzoned or the digits aren't a real date."""
    if not raw_time or len(raw_time) < 18:
        return None
    sign, minutes = raw_time[-4], raw_time[-3:]
    if sign not in "+-" or not minutes.isdigit() or not raw_time[:14].isdigit():
        return None
    try:
        wall = datetime.strptime(raw_time[:14], "%Y%m%d%H%M%S")
    except ValueError:
        return None
    offset = timedelta(minutes=int(minutes)) * (1 if sign == "+" else -1)
    try:
        return (wall - offset).strftime("%Y-%m-%dT%H:%M:%SZ")
    except OverflowError:
        return None


def _apply_last_used_time(fields: dict) -> None:
    raw = fields.get("last_used_time")
    fields["last_used_time_raw"] = raw
    fields["time_zone_offset"] = raw[-4:] if raw else None
    fields["last_used_time"] = _last_used_time_to_iso(raw)


def _extract_fields(match: re.Match, field_names: list[str]) -> dict:
    return {name: _decode(match.group(name)) for name in field_names}


_NULLDEL_FIELD_NAMES = [
    "additional_product_codes", "company_name", "explorer_file_name", "file_description",
    "file_properties_hash", "file_version", "folder_path", "last_used_time", "last_user_name",
    "msi_display_name", "msi_publisher", "msi_version", "original_file_name",
    "product_language", "product_name", "product_version", "software_properties_hash",
]
_XML_FIELD_NAMES = _NULLDEL_FIELD_NAMES + ["file_size", "product_code"]


def _parse_full_record(match: re.Match) -> dict:
    fields = _extract_fields(match, _NULLDEL_FIELD_NAMES)
    header = match.group("GUID") + match.group("rua_header")
    record_type = "vista_or_later" if _CCM_RUA_GUID_VISTA in header else "xp"

    timestamp_1 = timestamp_2 = file_size = launch_count = None
    header_match = _FULL_HEADER_RE.search(header)
    if header_match:
        timestamp_1 = _filetime_to_iso(header_match.group("timestamp_1"))
        timestamp_2 = _filetime_to_iso(header_match.group("timestamp_2"))
        try:
            file_size = struct.unpack("<L", header_match.group("file_size"))[0]
            launch_count = struct.unpack("<L", header_match.group("launch_count"))[0]
        except struct.error:
            pass

    fields.update({
        "record_type": record_type,
        "file_size": file_size,
        "launch_count": launch_count,
        "timestamp_1": timestamp_1,
        "timestamp_2": timestamp_2,
    })
    _apply_last_used_time(fields)
    return fields


def _parse_carved_record(match: re.Match) -> dict:
    fields = _extract_fields(match, _NULLDEL_FIELD_NAMES)
    fields.update({
        "record_type": "carved_partial",
        "file_size": None, "launch_count": None, "timestamp_1": None, "timestamp_2": None,
    })
    _apply_last_used_time(fields)
    return fields


def _parse_xml_record(match: re.Match) -> dict:
    fields = _extract_fields(match, _XML_FIELD_NAMES)
    if fields.get("folder_path"):
        fields["folder_path"] = fields["folder_path"].replace("\\\\", "\\")
    if fields.get("last_user_name"):
        fields["last_user_name"] = fields["last_user_name"].replace("\\\\", "\\")
    fields.update({
        "record_type": "xml", "launch_count": None, "timestamp_1": None, "timestamp_2": None,
    })
    _apply_last_used_time(fields)
    return fields


def run(
    objects_data_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Carve CCM_RUA records from OBJECTS.DATA (a pathlib.Path or a dissect
    virtual path). Never raises."""
    stats = {"ok": False, "records_found": 0, "windows_ignored": 0, "windows_unmatched": 0}
    try:
        with objects_data_path.open("rb") as fh:
            content = fh.read()
    except OSError as exc:
        log.warning("Could not read %s: %s", objects_data_path, exc)
        return [], stats

    source_path = (evidence_paths or {}).get(str(objects_data_path), str(objects_data_path))

    seen_windows: set[bytes] = set()
    for m in re.finditer(re.escape(_NEEDLE), content):
        start = max(0, m.start() - _CONTEXT_BEFORE)
        end = min(len(content), m.end() + _CONTEXT_AFTER)
        seen_windows.add(content[start:end])

    records: list[dict] = []
    for window in seen_windows:
        try:
            full_match = _NULLDEL_FULL_RE.search(window)
            carve_match = _NULLDEL_CARVE_RE.search(window)
            xml_match = _XML_RE.search(window)

            if full_match:
                fields = _parse_full_record(full_match)
            elif carve_match:
                fields = _parse_carved_record(carve_match)
            elif xml_match:
                fields = _parse_xml_record(xml_match)
            else:
                if any(needle in window for needle in _IGNORED_NEEDLES):
                    stats["windows_ignored"] += 1
                elif b"CCM_RecentlyUsedApps>" in window and b"</CCM_RecentlyUsedApps>" not in window:
                    stats["windows_ignored"] += 1
                else:
                    stats["windows_unmatched"] += 1
                    log.debug("Unmatched CCM_RUA window (first 100 bytes): %r", window[:100])
                continue

            records.append({
                "timestamp": fields.get("last_used_time"),
                "timestamp_desc": "Last Used Time" if fields.get("last_used_time") else None,
                "kind": "event",
                "artifact_type": "ccm:recently_used_app",
                "computer_name": computer_name,
                "user": fields.get("last_user_name"),
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": fields,
            })
        except Exception as exc:  # noqa: BLE001 -- one bad window shouldn't lose the rest
            log.warning("Could not parse a CCM_RUA record: %s: %s", type(exc).__name__, exc)
            continue

    stats["ok"] = True
    stats["records_found"] = len(records)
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
    parser = argparse.ArgumentParser(description="Extract CCM_RecentlyUsedApps records from OBJECTS.DATA.")
    parser.add_argument("objects_data", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.objects_data, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("OBJECTS.DATA could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
