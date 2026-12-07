#!/usr/bin/env python3
r"""
system_config_parser.py
==========================
Extracts the "system_information" registry entries from this project's
bundled registry artifact reference (theramin_core/core/reference/
windows_registry_artifacts_schema_v0.3.json) -- used as a coverage
checklist, not an extraction spec, same discipline as the autostart/
user_activity/execution_artifacts expansions.

Named system_config_parser.py rather than matching the reference's own
"system_information" category name to avoid confusion with this
project's UNRELATED, already-existing sysinfo_parser.py -- that module
does live case-identification (OS version, installed software, user
profiles) for the case-creation wizard, a completely different
subsystem from run_parsers.py's per-case JSONL extraction pipeline
this module is part of. A little overlap in underlying facts (both
this module and sysinfo_parser.py read TimeZoneInformation, for
instance) is expected and fine -- different consumers, different
purposes, not a duplicate to reconcile.

Unlike the last two categories, all 11 reference entries here turned
out to be genuinely small, bounded, single-hive (SYSTEM) flat-value or
small-fixed-subkey reads -- no binary formats, no unbounded
namespaces, no detection-tier judgment calls needing deferral. All 11
are covered in this one pass, with two corrections caught by checking
real Windows internals rather than trusting the reference as a spec
(same posture as the Terminal Services catch in autostart_parser.py):

  - "System Environment Variables" lists a second key, bare
    "Environment", under hive: SOFTWARE -- but user-level environment
    variables live at HKCU\\Environment (NTUSER.DAT), not anywhere in
    SOFTWARE. The machine-wide key (SYSTEM\\...\\Session
    Manager\\Environment) is read from SYSTEM, and each user's
    Environment key from NTUSER.DAT (run_ntuser, --users-dir), as
    RegRipper's environment.pl and profiler.pl read both.
  - "Hibernate / Power Configuration" cites
    Control\\Session Manager\\Power as its key. HibernateEnabled and
    HiberFileSizePercent are in Control\\Power, but HiberbootEnabled
    ("fast startup") is in Session Manager\\Power after all: on five
    real SYSTEM hives (TESTPC01, TESTFS01, TESTRD-08, TESTFS02,
    TESTWS05) it is there and never in Control\\Power. This said
    the opposite until 2026-11-05, so HiberbootEnabled was never read.
    Both keys are read into one record (hiberboot_key_path names the
    second).

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here. SafeBoot's Minimal/Network subkeys are dumped
in full (this is a legitimate, usually-large baseline of built-in
driver/service names on a stock system) rather than filtered down to
"suspicious-looking" entries -- deciding which of those are unexpected
attacker additions needs a comparison baseline, which is a detection-
tier judgment, not extraction.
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

log = logging.getLogger("system_config_parser")
SOURCE_TOOL = "system_config_parser.py"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

_ENVIRONMENT_PATH = r"Control\Session Manager\Environment"
_USER_ENVIRONMENT_PATH = "Environment"
_BACKUP_RESTORE_PATH = r"Control\BackupRestore"
_BACKUP_RESTORE_LISTS = ["FilesNotToBackup", "FilesNotToSnapshot", "KeysNotToRestore"]
_MEMORY_MANAGEMENT_PATH = r"Control\Session Manager\Memory Management"
_PREFETCH_PARAMETERS_PATH = r"Control\Session Manager\Memory Management\PrefetchParameters"
_SAFEBOOT_PATH = r"Control\SafeBoot"
_SAFEBOOT_MODES = ["Minimal", "Network"]
_POWER_PATH = r"Control\Power"
_SESSION_POWER_PATH = r"Control\Session Manager\Power"
_WINDOWS_PATH = r"Control\Windows"
_SETUP_PATH = "Setup"  # HKLM\SYSTEM\Setup -- NOT under a ControlSet
_TIMEZONE_PATH = r"Control\TimeZoneInformation"
_CODEPAGE_PATH = r"Control\Nls\CodePage"
_WATCHDOG_DISPLAY_PATH = r"Control\Watchdog\Display"


def _filetime_to_iso(raw) -> Optional[str]:
    if raw is None:
        return None
    if isinstance(raw, bytes):
        if len(raw) < 8:
            return None
        value = struct.unpack("<Q", raw[:8])[0]
    elif isinstance(raw, int):
        value = raw
    else:
        return None
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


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
    duplicated in every parser here (no cross-parser utils module)."""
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
    every SYSTEM-hive parser here."""
    try:
        select = registry.open("Select")
        return select.value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return None


def _record(artifact_type: str, computer_name, source_path: str, data: dict, timestamp=None,
            kind: str = "config", timestamp_desc: Optional[str] = None, user: Optional[str] = None) -> dict:
    """Config records are timed by their key's last write
    (docs/REFERENCE.md, "A record's shape")."""
    if timestamp is None and data.get("key_last_write_time"):
        timestamp, timestamp_desc = data["key_last_write_time"], "Key Last Written"
    return {
        "timestamp": timestamp,
        "timestamp_desc": timestamp_desc if timestamp else None,
        "kind": kind,
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": user,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def _signed32(value):
    """TIME_ZONE_INFORMATION biases are LONGs stored as REG_DWORD (-60 reads as 4294967236)."""
    if isinstance(value, int) and value > 0x7FFFFFFF:
        return value - 0x100000000
    return value


def _named_values(key, names: list[str]) -> dict:
    data: dict = {}
    for name in names:
        try:
            data[name] = key.value(name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            data[name] = None
    return data


def _parse_environment_variables(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_ENVIRONMENT_PATH}")
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    return [_record("system_config:environment_variables", computer_name, source_path,
                    {"key_path": f"{cs}\\{_ENVIRONMENT_PATH}", "scope": "machine", "variables": values,
                     "key_last_write_time": _key_time(key)})]


def _parse_user_environment(registry, computer_name, user, source_path: str) -> list[dict]:
    key = _open_key(registry, _USER_ENVIRONMENT_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    return [_record("system_config:environment_variables", computer_name, source_path,
                    {"key_path": _USER_ENVIRONMENT_PATH, "scope": "user", "variables": values,
                     "key_last_write_time": _key_time(key)}, user=user)]


def _parse_backup_restore_exclusions(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_BACKUP_RESTORE_PATH}")
    if key is None:
        return []
    records: list[dict] = []
    for list_name in _BACKUP_RESTORE_LISTS:
        try:
            sub = key.subkey(list_name)
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        values = _dump_key_values(sub)
        if not values:
            continue
        records.append(_record(
            "system_config:backup_restore_exclusion", computer_name, source_path,
            {"key_path": f"{cs}\\{_BACKUP_RESTORE_PATH}\\{list_name}", "list_name": list_name, "entries": values,
             "key_last_write_time": _key_time(sub)},
        ))
    return records


def _parse_memory_management(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    mm_key = _open_key(registry, f"{cs}\\{_MEMORY_MANAGEMENT_PATH}")
    pf_key = _open_key(registry, f"{cs}\\{_PREFETCH_PARAMETERS_PATH}")
    if mm_key is None and pf_key is None:
        return []
    data: dict = {}
    if mm_key is not None:
        data.update(_named_values(mm_key, ["ClearPageFileAtShutdown", "DisablePagingExecutive",
                                           "PagingFiles", "ExistingPageFiles"]))
    if pf_key is not None:
        data.update(_named_values(pf_key, ["EnablePrefetcher", "EnableSuperfetch"]))
    if not any(v is not None for v in data.values()):
        return []
    for name in ("PagingFiles", "ExistingPageFiles"):
        if isinstance(data.get(name), list):
            data[name] = [v for v in data[name] if v]
    data["key_path"] = f"{cs}\\{_MEMORY_MANAGEMENT_PATH if mm_key is not None else _PREFETCH_PARAMETERS_PATH}"
    data["key_last_write_time"] = _key_time(mm_key) if mm_key is not None else None
    data["prefetch_parameters_last_write_time"] = _key_time(pf_key) if pf_key is not None else None
    return [_record("system_config:memory_management", computer_name, source_path, data)]


def _parse_safeboot(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_SAFEBOOT_PATH}")
    if key is None:
        return []
    records: list[dict] = []
    for mode in _SAFEBOOT_MODES:
        try:
            mode_key = key.subkey(mode)
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        try:
            entries = list(mode_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate SafeBoot\\%s: %s", mode, exc)
            continue
        for entry in entries:
            try:
                name = entry.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a SafeBoot\\%s subkey: %s", mode, exc)
                continue
            try:
                default_value = entry.value("(default)").value()
            except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                default_value = None
            records.append(_record(
                "system_config:safeboot_entry", computer_name, source_path,
                {"key_path": f"{cs}\\{_SAFEBOOT_PATH}\\{mode}\\{name}", "mode": mode, "name": name,
                 "type_label": default_value, "key_last_write_time": _key_time(entry)},
            ))
    return records


def _parse_control_set_selection(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, "Select")
    if key is None:
        return []
    data = _named_values(key, ["Current", "Default", "Failed", "LastKnownGood"])
    if not any(v is not None for v in data.values()):
        return []
    data["key_path"] = "Select"
    data["key_last_write_time"] = _key_time(key)
    return [_record("system_config:control_set_selection", computer_name, source_path, data)]


def _parse_ntds_parameters(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    """Domain controllers: where the AD DS database and its logs are (Services\\NTDS\\Parameters)."""
    path = f"{cs}\\Services\\NTDS\\Parameters"
    key = _open_key(registry, path)
    if key is None:
        return []
    data = _named_values(key, ["DSA Database file", "DSA Working Directory", "Database log files path", "Database backup path"])
    if not any(v is not None for v in data.values()):
        return []
    data["key_path"] = path
    data["key_last_write_time"] = _key_time(key)
    return [_record("system_config:ntds_parameters", computer_name, source_path, data)]


def _parse_power_configuration(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_POWER_PATH}")
    data = (_named_values(key, ["HibernateEnabled", "HibernateEnabledDefault", "HiberFileSizePercent",
                                "HiberbootEnabled", "CsEnabled"]) if key is not None else {})
    session = _open_key(registry, f"{cs}\\{_SESSION_POWER_PATH}")
    hiberboot = _named_values(session, ["HiberbootEnabled"]).get("HiberbootEnabled") if session is not None else None
    if hiberboot is not None:
        data["HiberbootEnabled"] = hiberboot
        data["hiberboot_key_path"] = f"{cs}\\{_SESSION_POWER_PATH}"
        data["hiberboot_key_last_write_time"] = _key_time(session)
    if not any(v is not None for v in data.values()):
        return []
    data["key_path"] = f"{cs}\\{_POWER_PATH}" if key is not None else None
    data["key_last_write_time"] = _key_time(key) if key is not None else None
    return [_record("system_config:power_configuration", computer_name, source_path, data)]


def _parse_shutdown_timestamp(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_WINDOWS_PATH}")
    if key is None:
        return []
    try:
        raw = key.value("ShutdownTime").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return []
    ts = _filetime_to_iso(raw)
    if ts is None:
        return []
    return [_record("system_config:shutdown_timestamp", computer_name, source_path,
                    {"key_path": f"{cs}\\{_WINDOWS_PATH}", "shutdown_time": ts, "key_last_write_time": _key_time(key)},
                    timestamp=ts,
                    kind="event", timestamp_desc="Last Shutdown")]


def _source_os_records(subkey, name: str, values: list[dict], computer_name, source_path: str) -> list[dict]:
    """RegRipper source_os.pl: Setup\\Source OS (Updated on <local time>),
    the OS a feature update replaced. InstallDate is Unix epoch,
    InstallTime a FILETIME (REG_QWORD)."""
    by_name = {v["name"]: v["value"] for v in values}
    install_date = by_name.get("InstallDate")
    install_time = _filetime_to_iso(by_name.get("InstallTime"))
    data = {
        "key_path": f"{_SETUP_PATH}\\{name}",
        "subkey_name": name,
        "updated_on": name.partition("(Updated on ")[2].rstrip(")") or None,
        "product_name": by_name.get("ProductName"),
        "current_build": by_name.get("CurrentBuild"),
        "build_lab": by_name.get("BuildLab"),
        "release_id": by_name.get("ReleaseId"),
        "registered_owner": by_name.get("RegisteredOwner"),
        "install_date": _unix_to_iso(install_date),
        "install_time": install_time,
        "values": values,
        "key_last_write_time": _key_time(subkey),
    }
    records = [_record("system_config:source_os", computer_name, source_path, data)]
    when = install_time or data["install_date"]
    if when:
        records.append(_record("system_config:source_os_install", computer_name, source_path, {
            "key_path": data["key_path"], "product_name": data["product_name"],
            "current_build": data["current_build"], "updated_on": data["updated_on"],
        }, timestamp=when, kind="event", timestamp_desc="Install Time"))
    return records


def _unix_to_iso(value) -> Optional[str]:
    if not isinstance(value, int) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _parse_setup_info(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _SETUP_PATH)
    if key is None:
        return []
    direct_values = _dump_key_values(key)
    records: list[dict] = []
    if direct_values:
        records.append(_record("system_config:setup_info", computer_name, source_path,
                               {"key_path": _SETUP_PATH, "values": direct_values, "key_last_write_time": _key_time(key)}))
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Setup subkeys: %s", exc)
        subkeys = []
    for subkey in subkeys:
        try:
            name = subkey.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a Setup subkey: %s", exc)
            continue
        values = _dump_key_values(subkey)
        if not values:
            continue
        if name.startswith("Source"):
            records += _source_os_records(subkey, name, values, computer_name, source_path)
            continue
        records.append(_record("system_config:setup_subkey", computer_name, source_path,
                               {"key_path": f"{_SETUP_PATH}\\{name}", "subkey_name": name, "values": values,
                                "key_last_write_time": _key_time(subkey)}))
    return records


def _parse_timezone(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_TIMEZONE_PATH}")
    if key is None:
        return []
    data = _named_values(key, [
        "TimeZoneKeyName", "Bias", "ActiveTimeBias", "StandardName", "StandardBias", "StandardStart",
        "DaylightName", "DaylightBias", "DaylightStart", "DynamicDaylightTimeDisabled",
    ])
    if not any(v is not None for v in data.values()):
        return []
    for name in ("Bias", "ActiveTimeBias", "StandardBias", "DaylightBias"):
        data[name] = _signed32(data[name])
    data["key_path"] = f"{cs}\\{_TIMEZONE_PATH}"
    data["key_last_write_time"] = _key_time(key)
    return [_record("system_config:timezone", computer_name, source_path, data)]


def _parse_codepage(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_CODEPAGE_PATH}")
    if key is None:
        return []
    data = _named_values(key, ["ACP", "OEMCP", "MACCP"])
    if not any(v is not None for v in data.values()):
        return []
    data["key_path"] = f"{cs}\\{_CODEPAGE_PATH}"
    data["key_last_write_time"] = _key_time(key)
    return [_record("system_config:codepage", computer_name, source_path, data)]


def _parse_watchdog_display(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_WATCHDOG_DISPLAY_PATH}")
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    return [_record("system_config:watchdog_display", computer_name, source_path,
                    {"key_path": f"{cs}\\{_WATCHDOG_DISPLAY_PATH}", "values": values, "key_last_write_time": _key_time(key)})]


def run_ntuser(
    ntuser_hive_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Per-user (NTUSER.DAT) environment variables. Never raises."""
    registry = _open_hive(ntuser_hive_path)
    if registry is None:
        return [], {"ok": False}
    source_path = (evidence_paths or {}).get(str(ntuser_hive_path), str(ntuser_hive_path))
    records = _parse_user_environment(registry, computer_name, user, source_path)
    return records, {"ok": True, "total_records": len(records), "environment_variables_records": len(records)}


def run(
    system_hive_path: Optional[Path], computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
    user_profiles: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature.
    Never raises -- a missing/corrupted SYSTEM hive returns ([], stats)
    with stats['ok'] = False.

    CONFIRMED REAL BUG, now fixed: two of these artifacts (Select\\
    itself, and Setup\\) are top-level keys that don't live under a
    ControlSet at all -- an earlier version gated ALL parsing behind a
    successful Select\\Current resolution, meaning a hive with a
    missing/corrupt Select key (which is exactly the scenario
    Current/LastKnownGood/Failed exist to help diagnose) silently lost
    every other artifact in this module too, including the two that
    never needed that resolution in the first place. Those two now run
    unconditionally; only the genuinely ControlSet-scoped artifacts are
    skipped when resolution fails.
    """
    records, stats = _run_system(system_hive_path, computer_name, evidence_paths) if system_hive_path else ([], {"ok": False})
    stats["users_checked"] = 0
    for user_name, paths in (user_profiles or {}).items():
        ntuser = paths.get("ntuser_hive")
        if ntuser is None:
            continue
        user_records, user_stats = run_ntuser(ntuser, computer_name=computer_name, user=user_name,
                                              evidence_paths=evidence_paths)
        if user_stats["ok"]:
            stats["ok"] = True
            stats["users_checked"] += 1
            records += user_records
            for k in ("total_records", "environment_variables_records"):
                stats[k] = stats.get(k, 0) + user_stats[k]
    return records, stats


def _run_system(system_hive_path: Path, computer_name, evidence_paths) -> tuple[list[dict], dict]:
    stats: dict = {"ok": False}
    registry = _open_hive(system_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(system_hive_path), str(system_hive_path))
    records: list[dict] = []
    records += _parse_control_set_selection(registry, computer_name, source_path)
    records += _parse_setup_info(registry, computer_name, source_path)

    control_set = _get_current_control_set(registry)
    if control_set is not None:
        cs = f"ControlSet{control_set:03d}"
        records += _parse_environment_variables(registry, cs, computer_name, source_path)
        records += _parse_backup_restore_exclusions(registry, cs, computer_name, source_path)
        records += _parse_memory_management(registry, cs, computer_name, source_path)
        records += _parse_safeboot(registry, cs, computer_name, source_path)
        records += _parse_power_configuration(registry, cs, computer_name, source_path)
        records += _parse_ntds_parameters(registry, cs, computer_name, source_path)
        records += _parse_shutdown_timestamp(registry, cs, computer_name, source_path)
        records += _parse_timezone(registry, cs, computer_name, source_path)
        records += _parse_codepage(registry, cs, computer_name, source_path)
        records += _parse_watchdog_display(registry, cs, computer_name, source_path)

    if not records:
        return [], stats

    stats = {"ok": True, "total_records": len(records), "control_set": control_set}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract system-configuration registry entries from a SYSTEM hive, "
                                                 "and per-user environment variables from NTUSER.DAT.")
    parser.add_argument("system_hive", type=Path, nargs="?", default=None)
    parser.add_argument("--ntuser-hive", type=Path, default=None)
    parser.add_argument("--user", default=None)
    parser.add_argument("--users-dir", type=Path, default=None,
                        help="Users folder: reads <user>/NTUSER.DAT for every profile")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()
    if args.system_hive is None and args.ntuser_hive is None and args.users_dir is None:
        parser.error("give a SYSTEM hive, --ntuser-hive or --users-dir")

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    problems = []
    records, stats = run(args.system_hive, computer_name=args.comp_name) if args.system_hive else ([], {"ok": True})
    if not stats["ok"]:
        problems.append("SYSTEM hive could not be parsed")
    ntuser_hives = [(args.ntuser_hive, args.user)] if args.ntuser_hive else []
    if args.users_dir:
        for profile in sorted(p for p in args.users_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            hive = next((f for f in profile.iterdir() if f.name.lower() == "ntuser.dat" and f.is_file()), None)
            if hive is not None:
                ntuser_hives.append((hive, profile.name))
    for hive, user in ntuser_hives:
        user_records, user_stats = run_ntuser(hive, computer_name=args.comp_name, user=user)
        records += user_records
        if not user_stats["ok"]:
            problems.append(f"NTUSER.DAT could not be parsed: {hive}")

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
