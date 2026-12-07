#!/usr/bin/env python3
r"""
execution_artifacts_parser.py
================================
Extracts the "execution_artifacts" registry entries from this project's
bundled registry artifact reference (theramin_core/core/reference/
windows_registry_artifacts_schema_v0.3.json) that AREN'T already
covered by an existing, dedicated parser -- used as a coverage
checklist, not an extraction spec, same discipline as autostart_
parser.py's and user_activity_parser.py's expansions.

Of the reference's 6 entries in this category, only 4 are genuinely
new work:

  - BAM: NOT included here -- already fully covered by bam_parser.py
    (SYSTEM\\...\\bam\\State\\UserSettings, per-SID, ControlSet-resolved,
    FILETIME-decoded). Duplicating that walk here would be pointless.
  - Syscache: NOT included here. Syscache.hve is a genuinely SEPARATE
    hive file (Windows\\AppCompat\\Programs\\Syscache.hve, Windows 7/XP
    era) that this project's case_identity.py/artifact_extract.py don't
    currently resolve at all -- adding it would mean new hive-discovery
    plumbing for an artifact whose entire relevance is an OS generation
    this project's other scope choices (BAM needs 1709+, PCA needs Win11
    22H2+) don't otherwise target. Deferred, not silently dropped --
    worth its own pass if a Windows 7 image is ever actually in scope.
  - SRUM: the SRUDB.dat ESE database itself is already fully covered by
    srum_parser.py. This module covers the SEPARATE, complementary
    registry-side fact the reference actually points at -- the
    Extensions key listing which SRUM data-collection extensions are
    active -- not a re-parse of the database.
  - ESENT Process History, Heap Leak Detection (RADAR): both extracted
    via a generic "dump every value under this subkey, verbatim"
    walk, NOT specific named fields -- neither artifact's value-name-
    level internal structure was found documented with usable
    confidence (same "detect, don't overclaim structure" posture as
    RecentApps/ACMru in user_activity_parser.py).
  - Tracing (tracing.pl): every Microsoft\\Tracing subkey (and Wow6432Node),
    one event per subkey timed by its last write. RAS creates
    `<program>_RASAPI32`/`_RASMANCS`/... when a program loads its tracing
    DLLs, so the program name is kept as `program`. tracing.pl skips a
    Tracing key with a single subkey (IpHlpSvc on every real hive here);
    those are reported too.
  - Disable Last Access Time: NtfsDisableLastAccessUpdate is a single,
    long-documented DWORD under Control\\FileSystem -- high confidence,
    read directly.

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here. NtfsDisableLastAccessUpdate is reported as-is
(and its value 1 genuinely does mean "access-time updates disabled,"
a fixed OS behavior, not a judgment) -- whether that's "suspicious" on
a given build/Windows version is left to a later pass, same as every
other raw-fact flag in this project.
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("execution_artifacts_parser")
SOURCE_TOOL = "execution_artifacts_parser.py"

_SRUM_EXTENSIONS_PATH = r"Microsoft\Windows NT\CurrentVersion\SRUM\Extensions"
_ESENT_PROCESS_PATH = r"Microsoft\ESENT\Process"
_RADAR_HEAP_LEAK_PATH = r"Microsoft\RADAR\HeapLeakDetection\DiagnosedApplications"
_FILESYSTEM_PATH = r"Control\FileSystem"
# RegRipper direct.pl: Direct*\MostRecentApplication under these
_DIRECTX_ROOTS = ("Microsoft", r"Wow6432Node\Microsoft")
_TRACING_PATHS = [r"Microsoft\Tracing", r"Wow6432Node\Microsoft\Tracing"]

# Verified directly against srum_parser.py's own real, Plaso-verified
# GUID constants -- the SRUM Extensions key's subkey GUIDs are the same
# extension GUIDs the SRUDB.dat tables themselves are keyed by, so this
# is a real cross-reference, not a guessed mapping.
# NtfsDisableLastAccessUpdate, as RegRipper disablelastaccess.pl decodes it.
# Windows 10 1803+ writes the 0x8000000N form (all four real SYSTEM hives
# here); 0 and 1 are the older form.
_LAST_ACCESS_POLICY = {
    0: ("Updates Enabled", False), 1: ("Updates Disabled", True),
    0x80000000: ("User Managed, Updates Enabled", False), 0x80000001: ("User Managed, Updates Disabled", True),
    0x80000002: ("System Managed, Updates Enabled", False), 0x80000003: ("System Managed, Updates Disabled", True),
}

_SRUM_EXTENSION_NAMES = {
    "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}": "Application Resource Usage",
    "{973F5D5C-1D90-4944-BE8E-24B94231A174}": "Network Data Usage",
}


def _open_hive(hive_path: Path) -> Optional[Registry.Registry]:
    try:
        fh = hive_path.open("rb")
        return Registry.Registry(fh)
    except Exception as exc:  # noqa: BLE001 -- a missing/corrupted hive means "skip
        # this data source," not a crash, matching every other parser here.
        log.warning("Could not open %s: %s: %s", hive_path, type(exc).__name__, exc)
        return None


def _open_key(registry, key_path: str):
    try:
        return registry.open(key_path)
    except Registry.RegistryKeyNotFoundException:
        return None
    except Exception as exc:  # noqa: BLE001
        log.warning("Unexpected error opening %s: %s: %s", key_path, type(exc).__name__, exc)
        return None


def _json_safe_data(data):
    """Recursively converts any raw bytes/bytearray found anywhere inside
    a record's `data` payload (dict values, list items, nested dicts) into
    a hex string, so json.dumps() never chokes on a REG_BINARY value that
    slipped through a generic dump. Applied once, at _record()'s single
    choke point, rather than at every individual .value() call site --
    several of THOSE sites (e.g. TrustRecords' 24-byte structure decode,
    MountedDevices' UTF-16LE device-path decode) genuinely need the raw
    bytes themselves first and do their own explicit .hex() conversion
    for what they emit, so sanitizing earlier would break them; sanitizing
    here catches everything else without disturbing that."""
    if isinstance(data, (bytes, bytearray)):
        return data.hex()
    if isinstance(data, dict):
        return {k: _json_safe_data(v) for k, v in data.items()}
    if isinstance(data, list):
        return [_json_safe_data(v) for v in data]
    if isinstance(data, tuple):
        return [_json_safe_data(v) for v in data]
    return data


def _dump_key_values(key) -> list[dict]:
    """Generic 'every value under this key, verbatim' dump -- same shape
    as autostart_parser.py/user_activity_parser.py's own helper,
    duplicated locally rather than imported (no cross-parser utils
    module, matching this project's one-parser-one-file convention)."""
    out: list[dict] = []
    try:
        values = list(key.values())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate values under %s: %s", key.path(), exc)
        return out
    for v in values:
        try:
            out.append({"name": v.name(), "value": v.value(), "value_type": v.value_type_str()})
        except Exception as exc:  # noqa: BLE001 -- one malformed value
            # shouldn't lose every other value under the same key.
            log.warning("Could not read a value under %s: %s", key.path(), exc)
    return out


def _get_current_control_set(registry) -> Optional[int]:
    """Same Select\\Current -> ControlSet00N resolution duplicated in
    every SYSTEM-hive parser here (services_parser.py, bam_parser.py,
    shimcache_parser.py, autostart_parser.py) -- see their docstrings
    for why this isn't a shared helper."""
    try:
        select = registry.open("Select")
        return select.value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return None


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def _filetime_to_iso(raw) -> Optional[str]:
    if isinstance(raw, datetime):
        return raw.strftime("%Y-%m-%dT%H:%M:%SZ") if raw.year > 1601 else None
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, (bytes, bytearray)) and len(raw) >= 8:
        value = struct.unpack("<Q", bytes(raw[:8]))[0]
    else:
        return None
    if not value:
        return None
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


_EVENT_TYPES = {"execution:heap_leak_detection", "execution:ras_tracing", "execution:directx_most_recent_application"}


def _record(artifact_type: str, computer_name, source_path: str, data: dict, timestamp=None,
            timestamp_desc: Optional[str] = None) -> dict:
    """Config records are timed by their key's last write
    (docs/REFERENCE.md, "A record's shape")."""
    if timestamp is None and artifact_type not in _EVENT_TYPES:
        timestamp = data.get("key_last_write_time")
    if timestamp and not timestamp_desc:
        timestamp_desc = "Key Last Written"
    return {
        "timestamp": timestamp,
        "timestamp_desc": timestamp_desc if timestamp else None,
        "kind": "event" if artifact_type in _EVENT_TYPES else "config",
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": None,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


def _parse_subkey_generic_dump(
    registry, key_path: str, artifact_type: str, id_field: str, computer_name, source_path: str,
    known_names: Optional[dict[str, str]] = None,
) -> list[dict]:
    """One record per subkey, carrying that subkey's own values verbatim
    -- see module docstring for why (uncertain value-name-level
    structure for these specific artifacts)."""
    key = _open_key(registry, key_path)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate subkeys under %s: %s", key_path, exc)
        return []

    records: list[dict] = []
    for subkey in subkeys:
        try:
            name = subkey.name()
            timestamp = _key_time(subkey)
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a subkey under %s: %s", key_path, exc)
            continue
        data = {"key_path": f"{key_path}\\{name}", id_field: name, "values": _dump_key_values(subkey),
                "key_last_write_time": timestamp}
        if known_names is not None:
            data["known_name"] = known_names.get(name.upper())
        records.append(_record(artifact_type, computer_name, source_path, data, timestamp=timestamp))
    return records


def _parse_disable_last_access_time(registry, control_set: int, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"ControlSet00{control_set}\\{_FILESYSTEM_PATH}")
    if key is None:
        return []
    try:
        raw = key.value("NtfsDisableLastAccessUpdate").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return []
    try:
        threshold = key.value("NtfsLastAccessUpdatePolicyVolumeSizeThreshold").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        threshold = None
    meaning, disabled = _LAST_ACCESS_POLICY.get(raw, (None, None)) if isinstance(raw, int) else (None, None)
    return [_record(
        "execution:disable_last_access_time", computer_name, source_path,
        {"key_path": f"ControlSet00{control_set}\\{_FILESYSTEM_PATH}", "raw_value": raw,
         "raw_value_hex": f"0x{raw:08x}" if isinstance(raw, int) else None, "policy": meaning,
         "last_access_time_updates_disabled": disabled, "volume_size_threshold": threshold,
         "key_last_write_time": _key_time(key)},
    )]


def _parse_srum_recordsets(registry, computer_name, source_path: str) -> list[dict]:
    """Extensions\\{GUID}\\RecordSets\\0\\<n> AppId (srum.pl: the AppId data
    after its first 8 bytes, NULs removed). Not present on any real hive here."""
    key = _open_key(registry, _SRUM_EXTENSIONS_PATH)
    if key is None:
        return []
    records = []
    for ext in key.subkeys():
        try:
            entries = list(ext.subkey("RecordSets").subkey("0").subkeys())
        except Registry.RegistryKeyNotFoundException:
            continue
        for entry in entries:
            try:
                raw = entry.value("AppId").value()
            except Registry.RegistryValueNotFoundException:
                raw = None
            if isinstance(raw, (bytes, bytearray)):
                app_id = bytes(raw[8:]).replace(b"\x00", b"").decode("latin-1")
            else:
                app_id = raw
            records.append(_record("execution:srum_extension_recordset", computer_name, source_path, {
                "key_path": f"{_SRUM_EXTENSIONS_PATH}\\{ext.name()}\\RecordSets\\0\\{entry.name()}",
                "extension_guid": ext.name(), "known_name": _SRUM_EXTENSION_NAMES.get(ext.name().upper()),
                "entry": entry.name(), "app_id": app_id, "key_last_write_time": _key_time(entry),
            }))
    return records


def _parse_heap_leak_detections(registry, computer_name, source_path: str) -> list[dict]:
    """One event per DiagnosedApplications\\<exe> LastDetectionTime (heap.pl)."""
    key = _open_key(registry, _RADAR_HEAP_LEAK_PATH)
    if key is None:
        return []
    records = []
    for sub in key.subkeys():
        try:
            when = _filetime_to_iso(sub.value("LastDetectionTime").value())
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            continue
        if when:
            records.append(_record("execution:heap_leak_detection", computer_name, source_path, {
                "key_path": f"{_RADAR_HEAP_LEAK_PATH}\\{sub.name()}", "application_name": sub.name(),
                "key_last_write_time": _key_time(sub),
            }, timestamp=when, timestamp_desc="Last Heap Leak Detection"))
    return records


def _parse_tracing(registry, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    for key_path in _TRACING_PATHS:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        try:
            subkeys = list(key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate %s: %s", key_path, exc)
            continue
        for sk in subkeys:
            name = sk.name()
            program, _, component = name.rpartition("_")
            if not (program and component.upper().startswith("RAS")):
                program, component = None, None
            key_time = _key_time(sk)
            records.append(_record("execution:ras_tracing", computer_name, source_path, {
                "key_path": f"{key_path}\\{name}", "subkey": name, "program": program, "component": component,
                "wow6432node": key_path.startswith("Wow6432Node"), "key_last_write_time": key_time,
            }, timestamp=key_time))
    return records


def _parse_directx_most_recent(registry, computer_name, source_path: str) -> list[dict]:
    """The last program to use DirectDraw/Direct3D/..., dated by the
    MostRecentApplication key's last write."""
    records: list[dict] = []
    for root in _DIRECTX_ROOTS:
        key = _open_key(registry, root)
        if key is None:
            continue
        try:
            subkeys = [k for k in key.subkeys() if k.name().startswith("Direct")]
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate %s: %s", root, exc)
            continue
        for sub in subkeys:
            try:
                app = sub.subkey("MostRecentApplication")
                name = app.value("Name").value()
            except Exception:  # noqa: BLE001 -- direct.pl reports only keys with a Name
                continue
            timestamp = _key_time(app)
            records.append(_record("execution:directx_most_recent_application", computer_name, source_path, {
                "key_path": f"{root}\\{sub.name()}\\MostRecentApplication",
                "component": sub.name(), "application": name, "key_last_write_time": timestamp,
            }, timestamp=timestamp))
    return records


def parse_software(
    software_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses the SOFTWARE-hive artifacts in this category. Never raises."""
    stats: dict = {"ok": False}
    registry = _open_hive(software_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(software_hive_path), str(software_hive_path))
    records: list[dict] = []
    records += _parse_subkey_generic_dump(
        registry, _SRUM_EXTENSIONS_PATH, "execution:srum_extension", "extension_guid",
        computer_name, source_path, known_names=_SRUM_EXTENSION_NAMES,
    )
    records += _parse_subkey_generic_dump(
        registry, _ESENT_PROCESS_PATH, "execution:esent_process", "process_name", computer_name, source_path,
    )
    records += _parse_subkey_generic_dump(
        registry, _RADAR_HEAP_LEAK_PATH, "execution:heap_leak_diagnosed_app", "application_name", computer_name, source_path,
    )
    records += _parse_heap_leak_detections(registry, computer_name, source_path)
    records += _parse_srum_recordsets(registry, computer_name, source_path)
    records += _parse_tracing(registry, computer_name, source_path)
    records += _parse_directx_most_recent(registry, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def parse_system(
    system_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses the SYSTEM-hive artifacts in this category. Never raises."""
    stats: dict = {"ok": False}
    registry = _open_hive(system_hive_path)
    if registry is None:
        return [], stats

    control_set = _get_current_control_set(registry)
    if control_set is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(system_hive_path), str(system_hive_path))
    records = _parse_disable_last_access_time(registry, control_set, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records), "control_set": control_set}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def run(
    software_hive_path: Optional[Path], system_hive_path: Optional[Path], computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature.
    Never raises."""
    all_records: list[dict] = []
    total_stats: dict = {"ok": False}

    if software_hive_path is not None:
        records, stats = parse_software(software_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            for k, v in stats.items():
                if k != "ok":
                    total_stats[k] = total_stats.get(k, 0) + v

    if system_hive_path is not None:
        records, stats = parse_system(system_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            for k, v in stats.items():
                if k != "ok":
                    total_stats[k] = total_stats.get(k, 0) + v

    return all_records, total_stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract execution-artifact registry entries (SRUM extensions, ESENT, RADAR heap leak, anti-forensic NTFS setting).")
    parser.add_argument("--software-hive", type=Path, default=None)
    parser.add_argument("--system-hive", type=Path, default=None)
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.software_hive, args.system_hive, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("SOFTWARE/SYSTEM hive could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
