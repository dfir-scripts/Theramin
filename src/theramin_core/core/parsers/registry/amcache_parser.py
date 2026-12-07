#!/usr/bin/env python3
r"""
amcache_parser.py -- Amcache.hve, Windows 10 1607+ schema and the older
Windows 8/8.1/2012 R2 layout.

Reads Root\InventoryApplicationFile, InventoryApplication,
InventoryDriverBinary, InventoryDevicePnp, InventoryDeviceContainer,
InventoryDriverPackage and InventoryApplicationShortcut. A hive without
InventoryApplicationFile but with Root\File or Root\Programs is the old
layout (stats["old_schema"]): Root\File\{volume}\{file reference} and
Root\Programs\{program id} are read into the same amcache:file and
amcache:application records; Root\Orphan and Root\Generic into
amcache:orphan and amcache:generic records. Windows 7 with the Amcache
update has both layouts (stats["old_layout"]): both are read.

Records:
  amcache:file               event, timed by the entry key's last write
                             (AmcacheParser's FileKeyLastWriteTimestamp).
  amcache:application        config, timed by the entry key's last write.
  amcache:application_event  one per InstallDate / MsiInstallDate
                             ("Installation Time").
  amcache:driver_binary, amcache:device_pnp, amcache:device_container,
  amcache:driver_package, amcache:application_shortcut
                             config, timed by the entry key's last write.
  amcache:file_event         old layout only: one per file modified (value
                             0x11, "File Last Modification Time") and
                             created (0x12, "Creation Time") FILETIME.
  amcache:driver_binary_event  the driver file's DriverLastWriteTime
                             ("File Last Modification Time"; UTC, equal to
                             the $MFT modified time of every driver checked).
DriverTimeStamp is the PE link time (Unix seconds, as AmcacheParser reads
it), data only (driver_link_time). DevicePnp InstallDate/FirstInstallDate,
DriverVerDate and DriverPackage Date are days with no time or zone, so
they stay in data (raw, plus a YYYY-MM-DD form).
Date strings are MM/DD/YYYY HH:MM:SS in UTC (Plaso's amcache.py reads
them so; TESTPC03, a UTC+4 system, has a VC++ redist InstallDate 2 s after
its Package Cache folder's $MFT creation time). The raw strings stay in
data (link_date, install_date) beside the ISO forms. LinkDate is the PE
header's link time, not something that happened on this system, so it
is data only (link_time). Windows writes ProductVersion into LinkDate
for some packaged apps (37 entries on DESKTOP-TEST001, every one equal
to its ProductVersion); link_time is then null. Every value the parser
doesn't name is kept in other_values.

Old layout: value names are hex numbers. File keys: 0 product name, 1
company, 3 language, 5 file version, 6 size, c description, f link time
(Unix seconds), 11/12 file modified/created and 17 last written to the
store (FILETIMEs), 15 full path, 100 program id, 101 "0000" + SHA1. A key
without 15 is still a record, with full_path null and hash_only true
(counted in files_without_path); AmcacheParser skips them. The key name holds the MFT sequence and entry (AmcacheParser's
FileEntryOld split). Program keys: 0 name, 1 version, 2 publisher, 3
language, 6 entry type, 7 uninstall key, a install time (Unix seconds), d
file paths, f/10 product/package code, 11/12 product/package codes,
Files the volume@file-reference keys of its files. Orphan keys are named
VolumeGuid@FileRef (Yogesh Khatri, "Amcache.hve - Part 2", 2013) and hold
one DWORD "c" whose meaning is undocumented (0 or 1); the FileRef splits as
File keys do. Generic\0 keys are "0000" + SHA1 file IDs or GUIDs, each with
an undocumented DWORD "0". Values are kept as written, not interpreted.

Runs as a standalone script, installed as th_amcache_parser.py.

Credits:
  - Driver/device/shortcut value names and their decoding from Eric
    Zimmerman's AmcacheParser (Amcache/AmcacheNew.cs), MIT.
  - Old layout: value numbers and the file-reference split from
    AmcacheParser (AmcacheOld.cs, FileEntryOld.cs);
    value meanings checked against Plaso's amcache.py and dissect.target's
    amcache.py (Programs 11/12 as Plaso names them).
  - Field meanings cross-checked against Securelist, Qazeer's
    InfoSec-Notes, cyberengage.org and amcacheparser.com; schema change
    per binaryforay.blogspot.com.
  - Hive access via python-registry, Willi Ballenthin (pip install python-registry).

Usage:
    amcache_parser.py Amcache.hve -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from Registry import Registry

log = logging.getLogger("amcache_parser")
SOURCE_TOOL = "amcache_parser.py (python-registry)"


def _get_value(key, name: str) -> Optional[str]:
    """Value or None; a blank string also reads as None."""
    try:
        value = key.value(name).value()
        if isinstance(value, str) and value.strip() == "":
            return None
        return value
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return None
    except Exception as exc:  # noqa: BLE001 -- logged so a read failure isn't mistaken for "absent"
        log.warning("Unexpected error reading value '%s': %s: %s", name, type(exc).__name__, exc)
        return None


def _date_to_iso(value) -> Optional[str]:
    """Amcache's MM/DD/YYYY HH:MM:SS (UTC) to ISO 8601; None if it isn't one."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value.strip(), "%m/%d/%Y %H:%M:%S").strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read a key's last-write time: %s", exc)
        return None


def _other_values(key, named: set[str]) -> dict:
    """Every value not already a named field (bytes as hex)."""
    out = {}
    try:
        for v in key.values():
            if v.name() in named:
                continue
            value = v.value()
            out[v.name()] = value.hex() if isinstance(value, (bytes, bytearray)) else value
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate values: %s", exc)
    return out


_FILE_NAMED = {"LowerCaseLongPath", "Name", "Publisher", "Version", "Size", "FileId", "LinkDate", "ProgramId", "BinaryType"}
_APP_NAMED = {"Name", "Publisher", "Version", "InstallDate", "MsiInstallDate"}


# Inventory sections other than files and applications: value name ->
# field name, per AmcacheParser's AmcacheNew.cs. Flags ("0"/"1") become
# booleans as there; every other value is kept as read.
_SECTIONS = {
    "InventoryDriverBinary": ("amcache:driver_binary", "drivers_parsed", {
        "DriverName": "driver_name", "Inf": "inf", "DriverVersion": "driver_version", "Product": "product",
        "ProductVersion": "product_version", "WdfVersion": "wdf_version", "DriverCompany": "driver_company",
        "DriverPackageStrongName": "driver_package_strong_name", "Service": "service",
        "DriverInBox": "driver_in_box", "DriverSigned": "driver_signed", "DriverIsKernelMode": "driver_is_kernel_mode",
        "DriverId": "driver_id", "DriverLastWriteTime": "driver_last_write_date", "DriverType": "driver_type",
        "DriverTimeStamp": "driver_timestamp", "DriverCheckSum": "driver_checksum", "ImageSize": "image_size",
    }),
    "InventoryDevicePnp": ("amcache:device_pnp", "device_pnps_parsed", {
        "BusReportedDescription": "bus_reported_description", "Class": "class", "ClassGuid": "class_guid",
        "COMPID": "compid", "ContainerId": "container_id", "Description": "description",
        "DeviceState": "device_state", "DriverId": "driver_id", "DriverName": "driver_name",
        "DriverPackageStrongName": "driver_package_strong_name", "DriverVerDate": "driver_ver_date",
        "DriverVerVersion": "driver_ver_version", "Enumerator": "enumerator", "HWID": "hwid", "Inf": "inf",
        "InstallState": "install_state", "Manufacturer": "manufacturer", "MatchingID": "matching_id",
        "Model": "model", "ParentId": "parent_id", "ProblemCode": "problem_code", "Provider": "provider",
        "Service": "service", "STACKID": "stackid", "InstallDate": "install_date",
        "FirstInstallDate": "first_install_date", "LocationPaths": "location_paths",
    }),
    "InventoryDeviceContainer": ("amcache:device_container", "device_containers_parsed", {
        "Categories": "categories", "DiscoveryMethod": "discovery_method", "FriendlyName": "friendly_name",
        "Icon": "icon", "IsActive": "is_active", "IsConnected": "is_connected",
        "IsMachineContainer": "is_machine_container", "IsNetworked": "is_networked", "IsPaired": "is_paired",
        "Manufacturer": "manufacturer", "ModelId": "model_id", "ModelName": "model_name",
        "ModelNumber": "model_number", "PrimaryCategory": "primary_category", "State": "state",
    }),
    "InventoryDriverPackage": ("amcache:driver_package", "driver_packages_parsed", {
        "Class": "class", "ClassGuid": "class_guid", "Date": "date", "Directory": "directory",
        "DriverInBox": "driver_in_box", "Hwids": "hwids", "Inf": "inf", "Provider": "provider",
        "SubmissionId": "submission_id", "SYSFILE": "sysfile", "Version": "version", "IsActive": "is_active",
    }),
    "InventoryApplicationShortcut": ("amcache:application_shortcut", "shortcuts_parsed", {
        "ShortcutPath": "shortcut_path", "ShortcutTargetPath": "shortcut_target_path",
        "ShortcutAumid": "shortcut_aumid", "ShortcutProgramId": "shortcut_program_id",
    }),
}
_FLAGS = {"DriverInBox", "DriverSigned", "DriverIsKernelMode", "IsActive", "IsConnected",
          "IsMachineContainer", "IsNetworked", "IsPaired"}


def _dashed_date_to_iso(value) -> Optional[str]:
    """MM-DD-YYYY (DevicePnp) or YYYY-M-D (DriverPackage) to YYYY-MM-DD; None otherwise."""
    if not isinstance(value, str):
        return None
    for fmt in ("%m-%d-%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(value.strip(), fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def _unix_to_iso(value) -> Optional[str]:
    if not isinstance(value, int) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _section_data(entry, fields: dict) -> dict:
    data = {}
    for value_name, field in fields.items():
        value = _get_value(entry, value_name)
        if value_name in _FLAGS and value is not None:
            value = str(value) == "1"
        data[field] = value
    return data


def _derived_fields(section: str, data: dict) -> None:
    """Decoded forms beside the raw values."""
    if "driver_id" in data:
        data["driver_id"] = _strip_sha1_padding(data["driver_id"])
    if section == "InventoryDriverBinary":
        data["driver_last_write_time"] = _date_to_iso(data["driver_last_write_date"])
        data["driver_link_time"] = _unix_to_iso(data["driver_timestamp"])
    elif section == "InventoryDevicePnp":
        data["install_day"] = _dashed_date_to_iso(data["install_date"])
        data["first_install_day"] = _dashed_date_to_iso(data["first_install_date"])
        data["driver_ver_day"] = _dashed_date_to_iso(data["driver_ver_date"])
    elif section == "InventoryDriverPackage":
        data["day"] = _dashed_date_to_iso(data["date"])


def _strip_sha1_padding(file_id: Optional[str]) -> Optional[str]:
    """FileId is "0000" + the 40-char SHA1."""
    if not file_id:
        return None
    return file_id[4:] if len(file_id) == 44 and file_id.startswith("0000") else file_id


_OLD_FILE_FIELDS = {
    "0": "product_name", "1": "publisher", "3": "language_code", "5": "version", "6": "size",
    "c": "file_description", "15": "full_path", "100": "program_id",
}
_OLD_FILE_NAMED = set(_OLD_FILE_FIELDS) | {"f", "11", "12", "17", "101"}
_OLD_PROGRAM_FIELDS = {
    "0": "name", "1": "version", "2": "publisher", "3": "language_code", "6": "entry_type",
    "f": "product_code", "10": "package_code",
}
_OLD_PROGRAM_LISTS = {"7": "uninstall_key", "d": "file_paths", "11": "product_codes", "12": "package_codes", "Files": "files"}
_OLD_PROGRAM_NAMED = set(_OLD_PROGRAM_FIELDS) | set(_OLD_PROGRAM_LISTS) | {"a"}


def _filetime_to_iso(value) -> Optional[str]:
    if not isinstance(value, int) or value <= 0:
        return None
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError):
        return None


def _file_reference(key_name: str) -> tuple[Optional[int], Optional[int]]:
    """(MFT entry, sequence) from an old-layout file key name, split as
    AmcacheParser's FileEntryOld does: sequence in the first four hex digits
    (trailing zeros dropped), entry in the rest."""
    padded = key_name.rjust(8, "0")
    try:
        return int(padded[4:], 16), int(padded[:4].rstrip("0") or "0", 16)
    except ValueError:
        return None, None


def _multi(value) -> Optional[list]:
    """REG_MULTI_SZ without its empty terminators."""
    if not isinstance(value, list):
        return None
    return [v for v in value if v] or None


def _parse_old_layout(registry, computer_name: Optional[str], source_path: str, stats: dict) -> list[dict]:
    """Root\\File and Root\\Programs: a Windows 8-era hive's only layout, a Windows 7 hive's older one."""
    records: list[dict] = []
    stats["files_without_path"] = 0

    def record(timestamp, timestamp_desc, kind, artifact_type, data):
        records.append({
            "timestamp": timestamp, "timestamp_desc": timestamp_desc, "kind": kind, "artifact_type": artifact_type,
            "computer_name": computer_name, "user": None, "source_tool": SOURCE_TOOL, "source_path": source_path,
            "data": data,
        })

    try:
        volumes = registry.open("Root\\File").subkeys()
    except Registry.RegistryKeyNotFoundException:
        volumes = []
    for volume in volumes:
        for entry in volume.subkeys():
            try:
                volume_id, entry_name = volume.name(), entry.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a Root\\File subkey name: %s", exc)
                continue
            data = {field: _get_value(entry, name) for name, field in _OLD_FILE_FIELDS.items()}
            if data["full_path"] is None:
                stats["files_without_path"] += 1
            key_path = f"Root\\File\\{volume_id}\\{entry_name}"
            key_time = _key_time(entry)
            mft_entry, mft_sequence = _file_reference(entry_name)
            sha1 = _get_value(entry, "101")
            link = _get_value(entry, "f")
            data.update({
                "key_path": key_path, "entry_key": entry_name, "volume_id": volume_id,
                "hash_only": data["full_path"] is None,
                "mft_entry": mft_entry, "mft_sequence": mft_sequence,
                "sha1": sha1[4:].lower() if isinstance(sha1, str) and len(sha1) > 4 else None,
                "link_timestamp": link, "link_time": _unix_to_iso(link),
                "file_modified_time": _filetime_to_iso(_get_value(entry, "11")),
                "file_created_time": _filetime_to_iso(_get_value(entry, "12")),
                "store_last_modified_time": _filetime_to_iso(_get_value(entry, "17")),
                "other_values": _other_values(entry, _OLD_FILE_NAMED),
                "key_last_write_time": key_time,
            })
            record(key_time, "Key Last Written" if key_time else None, "event", "amcache:file", data)
            for event, field, desc in (("file_modified", "file_modified_time", "File Last Modification Time"),
                                       ("file_created", "file_created_time", "Creation Time")):
                if data[field]:
                    record(data[field], desc, "event", "amcache:file_event",
                           {"key_path": key_path, "event": event, "full_path": data["full_path"], "sha1": data["sha1"],
                            "program_id": data["program_id"]})
            stats["files_parsed"] += 1

    try:
        programs = registry.open("Root\\Programs").subkeys()
    except Registry.RegistryKeyNotFoundException:
        programs = []
    for entry in programs:
        try:
            entry_name = entry.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a Root\\Programs subkey name: %s", exc)
            continue
        key_time = _key_time(entry)
        install = _get_value(entry, "a")
        app = {
            "key_path": f"Root\\Programs\\{entry_name}", "program_id": entry_name,
            **{field: _get_value(entry, name) for name, field in _OLD_PROGRAM_FIELDS.items()},
            **{field: _multi(_get_value(entry, name)) for name, field in _OLD_PROGRAM_LISTS.items()},
            "install_epoch": install, "install_time": _unix_to_iso(install),
            "other_values": _other_values(entry, _OLD_PROGRAM_NAMED),
            "key_last_write_time": key_time,
        }
        record(key_time, "Key Last Written" if key_time else None, "config", "amcache:application", app)
        if app["install_time"]:
            record(app["install_time"], "Installation Time", "event", "amcache:application_event",
                   {"key_path": app["key_path"], "event": "install", "program_id": entry_name, "name": app["name"],
                    "publisher": app["publisher"], "version": app["version"]})
        stats["applications_parsed"] += 1

    stats["orphans_parsed"] = stats["generic_parsed"] = 0
    try:
        orphans = registry.open("Root\\Orphan").subkeys()
    except Registry.RegistryKeyNotFoundException:
        orphans = []
    for entry in orphans:
        try:
            entry_name = entry.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a Root\\Orphan subkey name: %s", exc)
            continue
        volume_id, _, reference = entry_name.rpartition("@")
        mft_entry, mft_sequence = _file_reference(reference) if reference else (None, None)
        key_time = _key_time(entry)
        record(key_time, "Key Last Written" if key_time else None, "config", "amcache:orphan", {
            "key_path": f"Root\\Orphan\\{entry_name}", "entry_key": entry_name, "volume_id": volume_id or None,
            "file_reference": reference or None, "mft_entry": mft_entry, "mft_sequence": mft_sequence,
            "values": _other_values(entry, set()), "key_last_write_time": key_time})
        stats["orphans_parsed"] += 1
    try:
        generic = [(g, k) for g in registry.open("Root\\Generic").subkeys() for k in g.subkeys()]
    except Registry.RegistryKeyNotFoundException:
        generic = []
    for group, entry in generic:
        try:
            group_name, entry_name = group.name(), entry.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a Root\\Generic subkey name: %s", exc)
            continue
        file_id = len(entry_name) == 44 and entry_name.startswith("0000")
        key_time = _key_time(entry)
        record(key_time, "Key Last Written" if key_time else None, "config", "amcache:generic", {
            "key_path": f"Root\\Generic\\{group_name}\\{entry_name}", "entry_key": entry_name,
            "id_type": "file_id" if file_id else "other", "sha1": entry_name[4:].lower() if file_id else None,
            "values": _other_values(entry, set()), "key_last_write_time": key_time})
        stats["generic_parsed"] += 1

    return records


def parse_hive(
    amcache_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse Amcache.hve. Never raises; stats["ok"] is False on failure.
    `amcache_hive_path` may be a pathlib.Path or a dissect virtual path."""
    stats = {"ok": False, "files_parsed": 0, "applications_parsed": 0, "old_schema": False}
    source_path = (evidence_paths or {}).get(str(amcache_hive_path), str(amcache_hive_path))
    try:
        fh = amcache_hive_path.open("rb")
        registry = Registry.Registry(fh)
    except Exception as exc:  # noqa: BLE001 -- a malformed hive raises struct.error, among others
        log.warning("Could not open %s: %s: %s", amcache_hive_path, type(exc).__name__, exc)
        return [], stats

    records: list[dict] = []

    # --- the old layout (Root\\File, Root\\Programs): alone on Windows 8-era hives, and beside the Inventory keys on
    # Windows 7 with the Amcache update -- both are read. Only reading it when InventoryApplicationFile was missing lost
    # every Root\\File entry of such a hive (1,547 on each of two Windows 7 hosts, 2026-11-14).
    has_old = False
    for old_key in ("Root\\File", "Root\\Programs"):
        try:
            registry.open(old_key)
            has_old = True
            break
        except Registry.RegistryKeyNotFoundException:
            pass
    try:
        file_key = registry.open("Root\\InventoryApplicationFile")
    except Registry.RegistryKeyNotFoundException:
        file_key = None
        if not has_old:
            log.info("Root\\InventoryApplicationFile not found")
    stats["old_schema"] = has_old and file_key is None
    stats["old_layout"] = has_old
    if has_old:
        records.extend(_parse_old_layout(registry, computer_name, source_path, stats))

    if file_key is not None:
        for entry in file_key.subkeys():
            try:
                entry_name = entry.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read an InventoryApplicationFile subkey name: %s", exc)
                continue

            link_date = _get_value(entry, "LinkDate")
            full_path = _get_value(entry, "LowerCaseLongPath")
            sha1 = _strip_sha1_padding(_get_value(entry, "FileId"))

            if (full_path is None or sha1 is None) and stats["files_parsed"] < 3:
                # Diagnostic: log what value names an entry actually has (first few only).
                try:
                    real_names = [v.name() for v in entry.values()]
                    log.warning(
                        "Entry %r missing full_path/sha1 -- actual value names present: %s",
                        entry_name, real_names,
                    )
                except Exception as exc:  # noqa: BLE001
                    log.warning("Could not enumerate values on entry %r: %s", entry_name, exc)

            key_time = _key_time(entry)
            records.append({
                "timestamp": key_time,
                "timestamp_desc": "Key Last Written" if key_time else None,
                "kind": "event",
                "artifact_type": "amcache:file",
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": {
                    "key_path": f"Root\\InventoryApplicationFile\\{entry_name}",
                    "entry_key": entry_name,
                    "full_path": full_path,
                    "name": _get_value(entry, "Name"),
                    "publisher": _get_value(entry, "Publisher"),
                    "version": _get_value(entry, "Version"),
                    "size": _get_value(entry, "Size"),
                    "sha1": sha1,
                    "link_date": link_date,
                    "link_time": _date_to_iso(link_date),
                    "program_id": _get_value(entry, "ProgramId"),
                    "binary_type": _get_value(entry, "BinaryType"),
                    "other_values": _other_values(entry, _FILE_NAMED),
                    "key_last_write_time": key_time,
                },
            })
            stats["files_parsed"] += 1

    # --- InventoryApplication ---
    try:
        app_key = registry.open("Root\\InventoryApplication")
    except Registry.RegistryKeyNotFoundException:
        app_key = None

    if app_key is not None:
        for entry in app_key.subkeys():
            try:
                entry_name = entry.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read an InventoryApplication subkey name: %s", exc)
                continue

            install_date = _get_value(entry, "InstallDate")
            msi_install_date = _get_value(entry, "MsiInstallDate")
            key_time = _key_time(entry)
            app = {
                "key_path": f"Root\\InventoryApplication\\{entry_name}",
                "program_id": entry_name,
                "name": _get_value(entry, "Name"),
                "publisher": _get_value(entry, "Publisher"),
                "version": _get_value(entry, "Version"),
                "install_date": install_date,
                "install_time": _date_to_iso(install_date),
                "msi_install_date": msi_install_date,
                "msi_install_time": _date_to_iso(msi_install_date),
                "other_values": _other_values(entry, _APP_NAMED),
                "key_last_write_time": key_time,
            }
            records.append({
                "timestamp": key_time,
                "timestamp_desc": "Key Last Written" if key_time else None,
                "kind": "config",
                "artifact_type": "amcache:application",
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": app,
            })
            for event, field in (("install", "install_time"), ("msi_install", "msi_install_time")):
                if app[field]:
                    records.append({
                        "timestamp": app[field],
                        "timestamp_desc": "Installation Time",
                        "kind": "event",
                        "artifact_type": "amcache:application_event",
                        "computer_name": computer_name,
                        "user": None,
                        "source_tool": SOURCE_TOOL,
                        "source_path": source_path,
                        "data": {"key_path": app["key_path"], "event": event, "program_id": entry_name, "name": app["name"],
                                 "publisher": app["publisher"], "version": app["version"]},
                    })
            stats["applications_parsed"] += 1

    # --- Driver, device and shortcut inventories ---
    for section, (artifact_type, counter, fields) in _SECTIONS.items():
        stats[counter] = 0
        try:
            section_key = registry.open("Root\\" + section)
        except Registry.RegistryKeyNotFoundException:
            continue
        for entry in section_key.subkeys():
            try:
                entry_name = entry.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a %s subkey name: %s", section, exc)
                continue
            key_time = _key_time(entry)
            data = {"key_path": f"Root\\{section}\\{entry_name}", "entry_key": entry_name, **_section_data(entry, fields)}
            _derived_fields(section, data)
            data["other_values"] = _other_values(entry, set(fields) | {"(default)"})
            data["key_last_write_time"] = key_time
            records.append({
                "timestamp": key_time,
                "timestamp_desc": "Key Last Written" if key_time else None,
                "kind": "config",
                "artifact_type": artifact_type,
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": data,
            })
            if section == "InventoryDriverBinary" and data["driver_last_write_time"]:
                records.append({
                    "timestamp": data["driver_last_write_time"],
                    "timestamp_desc": "File Last Modification Time",
                    "kind": "event",
                    "artifact_type": "amcache:driver_binary_event",
                    "computer_name": computer_name,
                    "user": None,
                    "source_tool": SOURCE_TOOL,
                    "source_path": source_path,
                    "data": {"key_path": data["key_path"], "event": "driver_modified", "entry_key": entry_name,
                             "driver_name": data["driver_name"], "service": data["service"],
                             "driver_company": data["driver_company"], "driver_id": data["driver_id"]},
                })
            stats[counter] += 1

    stats["ok"] = True
    return records, stats


def run(
    amcache_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    return parse_hive(amcache_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)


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
    parser = argparse.ArgumentParser(description="Parse Amcache.hve (Windows 10+ schema and the Windows 8-era layout).")
    parser.add_argument("amcache_hive", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.amcache_hive, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("Amcache.hve could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
