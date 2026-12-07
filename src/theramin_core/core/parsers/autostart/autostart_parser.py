#!/usr/bin/env python3
r"""
autostart_parser.py -- registry autostart/persistence locations in SOFTWARE, SYSTEM and NTUSER.DAT.

Raw values only, no suspicion flags. Covers Run/RunOnce (+ StartupApproved
state), Winlogon, IFEO, Active Setup, AppInit_DLLs, Browser Helper Objects,
shell folders, RunMRU, LSA/security packages, print monitors, pending
file renames, network provider order, BootExecute, Terminal Services and
other keys from theramin_core/core/reference/windows_registry_artifacts_schema_v0.3.json's
autostart_and_persistence category.

Also, as RegRipper reads them: RunOnceEx (runonceex.pl), AppKey ShellExecute/
Association (appkeys.pl), ShellIconOverlayIdentifiers (shelloverlay.pl),
DisplayCalibrator (calibrator.pl), Group Policy Startup/Shutdown and Logon/
Logoff scripts (psscript.pl reads Startup\0\0 only), cached shell extensions
(cached.pl: a FILETIME at offset 8, the extension's first load), Multimedia\
Other and CTF LangBarAddIn (mmo.pl), and the per-user OSVersion value
(osversion.pl).

Run keys as run.pl reads them (Run, RunOnce, RunServices, Policies\Explorer\
Run, Terminal Server\Install, Wow6432Node; values of their subkeys too),
IFEO in both views with imagefile.pl's Auto/AuditLevel/CWDIllegalInDllSearch
(no Debugger: ifeo_setting), Drivers32 in both views, the per-user
Windows\load/run values (load.pl) and RunVirtual in SOFTWARE and NTUSER.DAT.
Winlogon in both views, with TaskMan, System and every Shell* value
(winlogon_tln.pl; there is no winlogon.pl in RegRipper 3.0).

StartupApproved (Explorer\StartupApproved\Run|Run32|StartupFolder): first
byte 0x02 = enabled, 0x03 = disabled with the disable time as a FILETIME at
offset 4 (0x01/0x04/0x06 seen on real data, undocumented, kept as raw_hex).
Merged into the matching Run value's record; values with no Run value
(Startup folder files, removed Run values) are startup_approved records, and
each disable time is a startup_approved_disabled event.

Runs as a standalone script, installed as th_autostart_parser.py.

Credits:
  - Key/value locations per Microsoft documentation and RegRipper plugin
    behavior (Harlan Carvey).
  - Hive access via python-registry, Willi Ballenthin.

Usage:
    autostart_parser.py --software-hive SOFTWARE [--system-hive SYSTEM]
                        [--ntuser-hive NTUSER.DAT --user NAME] -o out.jsonl
                        [--format jsonl|json|csv] [--comp-name NAME]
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

log = logging.getLogger("autostart_parser")
SOURCE_TOOL = "autostart_parser.py"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# Run-key locations read by RegRipper's run.pl, plus each hive's RunOnce/Wow6432Node
# counterparts. (hive label, run type, path); NTUSER paths are under Software\.
_CV = r"Microsoft\Windows\CurrentVersion"
_TS_INSTALL = r"Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion"
_RUN_KEY_LOCATIONS = [
    ("HKLM", "Run", _CV + r"\Run"),
    ("HKLM", "RunOnce", _CV + r"\RunOnce"),
    ("HKLM", "RunServices", _CV + r"\RunServices"),
    ("HKLM", "RunServicesOnce", _CV + r"\RunServicesOnce"),
    ("HKLM", "PoliciesExplorerRun", _CV + r"\Policies\Explorer\Run"),
    ("HKLM", "TerminalServerInstallRun", _TS_INSTALL + r"\Run"),
    ("HKLM", "TerminalServerInstallRunOnce", _TS_INSTALL + r"\RunOnce"),
    ("HKLM_WOW6432Node", "Run", "WOW6432Node\\" + _CV + r"\Run"),
    ("HKLM_WOW6432Node", "RunOnce", "WOW6432Node\\" + _CV + r"\RunOnce"),
    ("HKLM_WOW6432Node", "PoliciesExplorerRun", "WOW6432Node\\" + _CV + r"\Policies\Explorer\Run"),
]
_RUN_KEY_LOCATIONS_HKCU = [
    ("HKCU", "Run", "Software\\" + _CV + r"\Run"),
    ("HKCU", "RunOnce", "Software\\" + _CV + r"\RunOnce"),
    ("HKCU", "RunServices", "Software\\" + _CV + r"\RunServices"),
    ("HKCU", "RunServicesOnce", "Software\\" + _CV + r"\RunServicesOnce"),
    ("HKCU", "PoliciesExplorerRun", "Software\\" + _CV + r"\Policies\Explorer\Run"),
    ("HKCU", "TerminalServerInstallRun", "Software\\" + _TS_INSTALL + r"\Run"),
    ("HKCU", "TerminalServerInstallRunOnce", "Software\\" + _TS_INSTALL + r"\RunOnce"),
    ("HKCU_WOW6432Node", "Run", "Software\\WOW6432Node\\" + _CV + r"\Run"),
    ("HKCU_WOW6432Node", "PoliciesExplorerRun", "Software\\WOW6432Node\\" + _CV + r"\Policies\Explorer\Run"),
]
# StartupApproved: Run applies to the native Run keys, Run32 to Wow6432Node's,
# StartupFolder to Startup folder files. (RegRipper's run.pl looks these up
# without "Explorer\", where they don't exist; RECmd's batch files use this path.)
_STARTUP_APPROVED_LOCATIONS = [
    ("HKLM", "Run", _CV + r"\Explorer\StartupApproved\Run"),
    ("HKLM_WOW6432Node", "Run32", _CV + r"\Explorer\StartupApproved\Run32"),
    ("HKLM", "StartupFolder", _CV + r"\Explorer\StartupApproved\StartupFolder"),
]
_STARTUP_APPROVED_LOCATIONS_HKCU = [
    ("HKCU", "Run", "Software\\" + _CV + r"\Explorer\StartupApproved\Run"),
    ("HKCU_WOW6432Node", "Run32", "Software\\" + _CV + r"\Explorer\StartupApproved\Run32"),
    ("HKCU", "StartupFolder", "Software\\" + _CV + r"\Explorer\StartupApproved\StartupFolder"),
]
_WINLOGON_PATH = r"Microsoft\Windows NT\CurrentVersion\Winlogon"
_WINLOGON_VALUES = ["Shell", "Userinit", "Notify", "TaskMan", "System"]
_IFEO_PATH = r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options"

_ACTIVE_SETUP_PATH = r"Microsoft\Active Setup\Installed Components"
_APPINIT_DLLS_LOCATIONS = [
    ("native", r"Microsoft\Windows NT\CurrentVersion\Windows"),
    ("wow6432node", r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows"),
]
_BHO_PATH = r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"
_NETSH_HELPER_PATH = r"Microsoft\NetSh"
_DRIVERS32_PATH = r"Microsoft\Windows NT\CurrentVersion\Drivers32"

_SHELL_FOLDERS_PATHS = [
    ("shell_folders", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"),
    ("user_shell_folders", r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"),
]
_RUNMRU_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
_APPV_RUNVIRTUAL_PATH = r"Microsoft\AppV\Client\RunVirtual"  # NTUSER: under Software\
_USER_WINDOWS_PATH = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"  # load.pl
_PENDING_GPO_PATH = r"Software\Microsoft\IEAK\GroupPolicy\PendingGPOs"

_RUNONCEEX_PATH = r"Microsoft\Windows\CurrentVersion\RunOnceEx"
_APPKEY_PATH = r"Microsoft\Windows\CurrentVersion\Explorer\AppKey"
_SHELL_OVERLAY_PATH = r"Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers"
_CALIBRATION_PATH = r"Microsoft\Windows NT\CurrentVersion\ICM\Calibration"
_GP_SCRIPT_ROOTS = [r"Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Scripts",
                    r"Microsoft\Windows\CurrentVersion\Group Policy\Scripts"]
_GP_SCRIPT_ROOT_HKCU = r"Software\Microsoft\Windows\CurrentVersion\Group Policy\Scripts"
_SHELL_EXT_CACHED_PATH = r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Cached"
_MULTIMEDIA_OTHER_PATH = r"Software\Microsoft\Multimedia\Other"
_LANGBAR_ADDIN_PATH = r"Software\Microsoft\CTF\LangBarAddIn"
_OSVERSION_KEY_PATH = r"Software\Microsoft"
# Interface names for the second GUID of a Cached value name, from cached.pl.
_CACHED_INTERFACES = {
    "{3EC36F3E-5BA3-4C3D-BF39-10F76C3F7CC6}": "IDriveFolderExt",
    "{000214E4-0000-0000-C000-000000000046}": "IContextMenu",
    "{7F9185B0-CB92-43C5-80A9-92277A4F7B54}": "IExecuteCommand",
    "{000214FA-0000-0000-C000-000000000046}": "IExtractIconW",
    "{000214F9-0000-0000-C000-000000000046}": "IShellLinkW",
    "{0C6C4200-C589-11D0-999A-00C04FD655E1}": "IShellIconOverlayIdentifier",
    "{BDDACB60-7657-47AE-8445-D23E1ACF82AE}": "IExplorerCommandState",
    "{0C733A8A-2A1C-11CE-ADE5-00AA0044773D}": "IDBProperties",
    "{ADD8BA80-002B-11D0-8F0F-00C04FD7D062}": "IDelegateFolder",
    "{000214E6-0000-0000-C000-000000000046}": "IShellFolder",
    "{000214FC-0000-0000-C000-000000000046}": "IShellCopyHookW",
    "{A08CE4D0-FA25-44AB-B57C-C7B1C323E0B9}": "IExplorerCommand",
    "{00000122-0000-0000-C000-000000000046}": "IDropTarget",
}

_APPCERT_DLLS_PATH = r"Control\Session Manager\AppCertDlls"
_LSA_PATH = r"Control\Lsa"
_LSA_MULTI_SZ_VALUES = ["Security Packages", "Authentication Packages", "Notification Packages"]
_LM_COMPATIBILITY_LEVELS = {
    0: "send_lm_and_ntlm",
    1: "send_lm_and_ntlm_use_ntlmv2_session_security_if_negotiated",
    2: "send_ntlm_response_only",
    3: "send_ntlmv2_response_only",
    4: "send_ntlmv2_response_only_refuse_lm",
    5: "send_ntlmv2_response_only_refuse_lm_and_ntlm",
}
_SECURITY_PROVIDERS_PATH = r"Control\SecurityProviders"
_PRINT_MONITORS_PATH = r"Control\Print\Monitors"
_SESSION_MANAGER_PATH = r"Control\Session Manager"
_KNOWN_DLLS_PATH = r"Control\Session Manager\KnownDLLs"
_NETWORK_PROVIDER_ORDER_PATH = r"Control\NetworkProvider\Order"
_SYSTEM_LOOKUP_PATH = r"Control\Windows\SystemLookup"
_SVCHOST_GROUPS_PATH = r"Microsoft\Windows NT\CurrentVersion\SvcHost"
_TERMINAL_SERVER_PATH = r"Control\Terminal Server"
_RDP_TCP_PATH = r"Control\Terminal Server\WinStations\RDP-Tcp"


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


def _open_hive(hive_path: Path) -> Optional[Registry.Registry]:
    try:
        fh = hive_path.open("rb")
        return Registry.Registry(fh)
    except Exception as exc:  # noqa: BLE001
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


def _key_timestamp(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read timestamp for %s: %s", key.path(), exc)
        return None


def _flag(value) -> Optional[bool]:
    """A policy switch read numerically whatever its type (a REG_SZ "0" is off)."""
    if value is None:
        return None
    try:
        return bool(int(str(value).strip(), 0))
    except ValueError:
        return bool(value)


def _json_safe_data(data):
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
    out: list[dict] = []
    try:
        values = list(key.values())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate values under %s: %s", key.path(), exc)
        return out
    for v in values:
        try:
            out.append({"name": v.name(), "value": v.value(), "value_type": v.value_type_str()})
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a value under %s: %s", key.path(), exc)
    return out


def _get_current_control_set(registry) -> Optional[int]:
    try:
        select = registry.open("Select")
        return select.value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return None


def _parse_startup_approved_value(raw: bytes) -> dict:
    """StartupApproved binary value -> enabled/disabled state and optional FILETIME."""
    if not raw:
        return {"enabled": None, "disabled_time": None, "raw_hex": None}
    state_byte = raw[0]
    enabled = {0x02: True, 0x03: False}.get(state_byte)
    disabled_time = None
    if enabled is False and len(raw) >= 12:
        disabled_time = _filetime_to_iso(raw[4:12])
    return {"enabled": enabled, "disabled_time": disabled_time, "raw_hex": raw.hex()}


def _run_key_values(key, key_path: str) -> list[tuple]:
    """(key_path, key, value name, data) for a Run key's values and, as run.pl
    reads them, its subkeys' values. An empty default value is skipped."""
    out: list[tuple] = []
    for k, path in [(key, key_path)] + [(sub, f"{key_path}\\{sub.name()}") for sub in _subkeys(key, key_path)]:
        try:
            values = list(k.values())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate values under %s: %s", path, exc)
            continue
        for v in values:
            try:
                name, data = v.name(), v.value()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a value under %s: %s", path, exc)
                continue
            if name == "" and data in ("", None):
                continue
            out.append((path, k, name, data))
    return out


def _parse_run_keys(
    registry,
    locations: list[tuple[str, str, str]],
    startup_approved: dict[tuple[str, str], dict],
    computer_name: Optional[str],
    user: Optional[str],
    source_path: str,
) -> list[dict]:
    """One record per Run-key value. Its StartupApproved state (Run for the
    native keys, Run32 for Wow6432Node's) is merged in and removed from
    `startup_approved`, so what is left there has no Run value."""
    records: list[dict] = []
    for hive_label, run_type, key_path in locations:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        approved_group = "Run32" if hive_label.endswith("WOW6432Node") else "Run"
        for path, k, name, command in _run_key_values(key, key_path):
            key_last_write_time = _key_timestamp(k)
            approval = None
            if run_type == "Run" and path == key_path:
                approval = startup_approved.pop((hive_label.split("_")[0], approved_group, name), None)
            records.append(_record("autostart:run_key", computer_name, user, source_path, {
                "hive": hive_label,
                "run_type": run_type,
                "key_path": path,
                "value_name": name,
                "command": command,
                "startup_approved_enabled": approval["enabled"] if approval else None,
                "startup_approved_disabled_time": approval["disabled_time"] if approval else None,
                "startup_approved_raw_hex": approval["raw_hex"] if approval else None,
                "startup_approved_key_last_write_time": approval["key_last_write_time"] if approval else None,
                "key_last_write_time": key_last_write_time,
            }, timestamp=key_last_write_time))
    return records


def _build_startup_approved_map(registry, locations: list[tuple[str, str, str]]) -> dict:
    """{(HKLM|HKCU, Run|Run32|StartupFolder, value name): decoded value}."""
    mapping: dict = {}
    for hive_label, group, key_path in locations:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        key_time = _key_timestamp(key)
        try:
            values = list(key.values())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate StartupApproved values under %s: %s", key_path, exc)
            continue
        for v in values:
            try:
                name = v.name()
                raw = v.raw_data()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a StartupApproved value under %s: %s", key_path, exc)
                continue
            mapping[(hive_label.split("_")[0], group, name)] = {
                **_parse_startup_approved_value(raw), "key_path": key_path, "key_last_write_time": key_time}
    return mapping


def _startup_approved_records(run_records: list[dict], leftover: dict, computer_name, user,
                              source_path: str) -> list[dict]:
    """StartupApproved values with no Run value (Startup folder files, or a
    Run value since removed) as their own records, and one event per
    disable time."""
    records = []
    for (hive, group, name), a in leftover.items():
        records.append(_record("autostart:startup_approved", computer_name, user, source_path, {
            "hive": hive, "group": group, "key_path": a["key_path"], "value_name": name,
            "enabled": a["enabled"], "disabled_time": a["disabled_time"], "raw_hex": a["raw_hex"],
            "key_last_write_time": a["key_last_write_time"],
        }, timestamp=a["key_last_write_time"]))
    for r in run_records + records:
        d = r["data"]
        when = d.get("startup_approved_disabled_time") or d.get("disabled_time")
        if not when:
            continue
        records.append(_record("autostart:startup_approved_disabled", computer_name, user, source_path, {
            "value_name": d["value_name"], "command": d.get("command"),
            "key_path": d["key_path"], "record_type": r["artifact_type"],
        }, timestamp=when, timestamp_desc="Startup Disabled"))
    return records


def _parse_winlogon(registry, computer_name: Optional[str], source_path: str) -> list[dict]:
    """Winlogon in both views, as winlogon_tln.pl reads it: Shell, Userinit,
    TaskMan, System, and every other value named Shell*."""
    records: list[dict] = []
    for view, key_path in (("native", _WINLOGON_PATH), ("wow6432node", "Wow6432Node\\" + _WINLOGON_PATH)):
        key = _open_key(registry, key_path)
        if key is None:
            continue
        data = {}
        for value_name in _WINLOGON_VALUES:
            try:
                data[value_name] = key.value(value_name).value()
            except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                data[value_name] = None
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read %s\\%s: %s", key_path, value_name, exc)
                data[value_name] = None
        other_shell = {}
        try:
            for value in key.values():
                name = value.name()
                if name.lower().startswith("shell") and name not in _WINLOGON_VALUES:
                    other_shell[name] = value.value()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not list %s values: %s", key_path, exc)

        if not any(data.values()) and not other_shell:
            continue

        key_last_write_time = _key_timestamp(key)
        records.append(_record("autostart:winlogon", computer_name, None, source_path, {
            "shell": data.get("Shell"),
            "userinit": data.get("Userinit"),
            "notify": data.get("Notify"),
            "taskman": data.get("TaskMan"),
            "system": data.get("System"),
            "other_shell_values": other_shell,
            "view": view,
            "key_path": key_path,
            "key_last_write_time": key_last_write_time,
        }, timestamp=key_last_write_time))
    return records


def _parse_ifeo(registry, computer_name: Optional[str], source_path: str) -> list[dict]:
    """IFEO subkeys with a Debugger, CWDIllegalInDllSearch, Auto or AuditLevel
    value (imagefile.pl); native and Wow6432Node. Without a Debugger it is an
    ifeo_setting record."""
    records: list[dict] = []
    for key_path in (_IFEO_PATH, "Wow6432Node\\" + _IFEO_PATH):
        key = _open_key(registry, key_path)
        if key is None:
            continue
        for subkey in _subkeys(key, key_path):
            image_name = subkey.name()
            if image_name.lower().startswith("your image file name here without a path"):
                continue
            values = {v["name"]: v["value"] for v in _dump_key_values(subkey)}
            debugger = values.get("Debugger")
            dll_search = values.get("CWDIllegalInDllSearch")
            if (debugger in (None, "") and dll_search in (None, "")
                    and "Auto" not in values and "AuditLevel" not in values):
                continue
            key_last_write_time = _key_timestamp(subkey)
            artifact_type = "autostart:ifeo_setting" if debugger in (None, "") else "autostart:ifeo_debugger"
            records.append(_record(artifact_type, computer_name, None, source_path, {
                "image_name": image_name,
                "key_path": f"{key_path}\\{image_name}",
                "debugger": debugger if debugger != "" else None,
                "cwd_illegal_in_dll_search": f"0x{dll_search:x}" if isinstance(dll_search, int) else dll_search,
                "auto": values.get("Auto"),
                "audit_level": values.get("AuditLevel"),
                "key_last_write_time": key_last_write_time,
            }, timestamp=key_last_write_time))
    return records


_HKLM_STAT_KEYS = [
    "run_key_records", "winlogon_records", "ifeo_records", "active_setup_records",
    "appinit_dlls_records", "browser_helper_object_records", "netsh_helper_dll_records", "drivers32_records",
]
_HKCU_STAT_KEYS = [
    "run_key_records", "startup_folder_path_records", "runmru_records",
    "appv_runvirtual_records", "pending_gpo_records",
]
_SYSTEM_STAT_KEYS = [
    "appcert_dll_records", "lsa_security_packages_records", "lsa_security_providers_records",
    "print_monitor_dll_records", "pending_file_rename_records", "known_dll_records",
    "network_provider_order_records", "boot_execute_records", "systemlookup_records",
    "svchost_group_records", "terminal_services_records",
]


def _build_stats(records: list[dict], known_keys: list[str], **extra) -> dict:
    return {
        "ok": True, "total_records": len(records),
        **{k: 0 for k in known_keys}, **_count_by_type(records), **extra,
    }


def _count_by_type(records: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        counts[key] = counts.get(key, 0) + 1
    return counts


def _merge_stats(total: dict, addition: dict) -> None:
    for k, v in addition.items():
        if k == "ok":
            continue
        total[k] = total.get(k, 0) + v


# Things that happened; the rest is configuration (docs/REFERENCE.md, "A record's shape").
_EVENT_TYPES = {"autostart:runmru", "autostart:shell_extension_cached", "autostart:startup_approved_disabled"}


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict, timestamp=None,
            timestamp_desc: Optional[str] = None) -> dict:
    """A timestamp passed without timestamp_desc is a key's last write."""
    if timestamp and not timestamp_desc:
        timestamp_desc = "Key Last Written"
    return {
        "timestamp": timestamp,
        "timestamp_desc": timestamp_desc if timestamp else None,
        "kind": "event" if artifact_type in _EVENT_TYPES else "config",
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": user,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


def _parse_active_setup(registry, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, _ACTIVE_SETUP_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Active Setup subkeys: %s", exc)
        return []

    records: list[dict] = []
    for subkey in subkeys:
        try:
            component_id = subkey.name()
            timestamp = _key_timestamp(subkey)
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read an Active Setup subkey: %s", exc)
            continue

        def _val(name: str):
            try:
                return subkey.value(name).value()
            except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                return None

        records.append(_record(
            "autostart:active_setup", computer_name, None, source_path,
            {
                "key_path": f"{_ACTIVE_SETUP_PATH}\\{component_id}",
                "component_id": component_id,
                "name": _val("(default)") or _val(""),
                "stub_path": _val("StubPath"),
                "version": _val("Version"),
                "is_installed": _val("IsInstalled"),
                "key_last_write_time": timestamp,
            },
            timestamp=timestamp,
        ))
    return records


def _parse_appinit_dlls(registry, computer_name: Optional[str], source_path: str) -> list[dict]:
    records: list[dict] = []
    for arch_label, key_path in _APPINIT_DLLS_LOCATIONS:
        key = _open_key(registry, key_path)
        if key is None:
            continue

        def _val(name: str):
            try:
                return key.value(name).value()
            except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                return None

        appinit_dlls = _val("AppInit_DLLs")
        load_flag = _val("LoadAppInit_DLLs")
        require_signed_flag = _val("RequireSignedAppInit_DLLs")
        if appinit_dlls is None and load_flag is None:
            continue

        key_last_write_time = _key_timestamp(key)
        records.append(_record(
            "autostart:appinit_dlls", computer_name, None, source_path,
            {
                "architecture": arch_label,
                "key_path": key_path,
                "appinit_dlls": appinit_dlls,
                "load_appinit_dlls": _flag(load_flag),
                "require_signed_appinit_dlls": _flag(require_signed_flag),
                "key_last_write_time": key_last_write_time,
            },
            timestamp=key_last_write_time,
        ))
    return records


def _parse_browser_helper_objects(registry, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, _BHO_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Browser Helper Objects subkeys: %s", exc)
        return []

    records: list[dict] = []
    for subkey in subkeys:
        try:
            clsid = subkey.name()
            timestamp = _key_timestamp(subkey)
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a Browser Helper Objects subkey: %s", exc)
            continue

        try:
            no_explorer = subkey.value("NoExplorer").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            no_explorer = None

        records.append(_record(
            "autostart:browser_helper_object", computer_name, None, source_path,
            {
                "key_path": f"{_BHO_PATH}\\{clsid}",
                "clsid": clsid,
                "no_explorer": _flag(no_explorer),
                "key_last_write_time": timestamp,
            },
            timestamp=timestamp,
        ))
    return records


def _parse_flat_key(
    registry, key_path: str, artifact_type: str, computer_name: Optional[str], source_path: str,
) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    key_last_write_time = _key_timestamp(key)
    return [
        _record(
            artifact_type, computer_name, None, source_path,
            {"key_path": key_path, **v, "key_last_write_time": key_last_write_time},
            timestamp=key_last_write_time,
        )
        for v in _dump_key_values(key)
    ]


def _default_value(key):
    for name in ("", "(default)"):
        try:
            return key.value(name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            continue
        except Exception:  # noqa: BLE001
            return None
    return None


def _subkeys(key, key_path: str) -> list:
    try:
        return list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate subkeys under %s: %s", key_path, exc)
        return []


def _parse_runonceex(registry, computer_name: Optional[str], source_path: str) -> list[dict]:
    # One record per RunOnceEx subkey: its values and its Depend subkey's values.
    key = _open_key(registry, _RUNONCEEX_PATH)
    if key is None:
        return []
    records: list[dict] = []
    for sub in _subkeys(key, _RUNONCEEX_PATH):
        timestamp = _key_timestamp(sub)
        try:
            depend = _dump_key_values(sub.subkey("Depend"))
        except Registry.RegistryKeyNotFoundException:
            depend = []
        records.append(_record("autostart:runonceex", computer_name, None, source_path, {
            "key_path": f"{_RUNONCEEX_PATH}\\{sub.name()}", "entry": sub.name(),
            "values": _dump_key_values(sub), "depend_values": depend, "key_last_write_time": timestamp,
        }, timestamp=timestamp))
    return records


def _parse_appkeys(registry, key_path: str, computer_name: Optional[str], user: Optional[str],
                   source_path: str) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    records: list[dict] = []
    for sub in _subkeys(key, key_path):
        values = {v["name"]: v["value"] for v in _dump_key_values(sub)}
        timestamp = _key_timestamp(sub)
        records.append(_record("autostart:appkey", computer_name, user, source_path, {
            "key_path": f"{key_path}\\{sub.name()}", "app_key": sub.name(),
            "ShellExecute": values.get("ShellExecute"), "Association": values.get("Association"),
            "values": values, "key_last_write_time": timestamp,
        }, timestamp=timestamp))
    return records


def _parse_shell_overlays(registry, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, _SHELL_OVERLAY_PATH)
    if key is None:
        return []
    records: list[dict] = []
    for sub in _subkeys(key, _SHELL_OVERLAY_PATH):
        timestamp = _key_timestamp(sub)
        records.append(_record("autostart:shell_icon_overlay", computer_name, None, source_path, {
            "key_path": f"{_SHELL_OVERLAY_PATH}\\{sub.name()}", "overlay_name": sub.name(),
            "clsid": _default_value(sub), "key_last_write_time": timestamp,
        }, timestamp=timestamp))
    return records


def _parse_display_calibrator(registry, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, _CALIBRATION_PATH)
    if key is None:
        return []
    values = {v["name"]: v["value"] for v in _dump_key_values(key)}
    if not values.get("DisplayCalibrator"):
        return []
    timestamp = _key_timestamp(key)
    return [_record("autostart:display_calibrator", computer_name, None, source_path, {
        "key_path": _CALIBRATION_PATH, "DisplayCalibrator": values["DisplayCalibrator"], "values": values,
        "key_last_write_time": timestamp,
    }, timestamp=timestamp)]


def _parse_gp_scripts(registry, roots: list[str], computer_name: Optional[str], user: Optional[str],
                      source_path: str) -> list[dict]:
    # <root>\<Startup|Shutdown|Logon|Logoff>\<GPO n>\<script n>; the GPO key
    # holds the GPO's name and path, each script key Script/Parameters.
    records: list[dict] = []
    for root in roots:
        root_key = _open_key(registry, root)
        if root_key is None:
            continue
        for phase in _subkeys(root_key, root):
            for gpo in _subkeys(phase, root):
                gpo_values = {v["name"]: v["value"] for v in _dump_key_values(gpo)}
                for script in _subkeys(gpo, root):
                    values = {v["name"]: v["value"] for v in _dump_key_values(script)}
                    timestamp = _key_timestamp(script)
                    records.append(_record("autostart:gp_script", computer_name, user, source_path, {
                        "key_path": f"{root}\\{phase.name()}\\{gpo.name()}\\{script.name()}",
                        "phase": phase.name(), "script": values.get("Script"), "parameters": values.get("Parameters"),
                        "gpo_name": gpo_values.get("GPOName") or gpo_values.get("DisplayName"),
                        "gpo_file_sys_path": gpo_values.get("FileSysPath"),
                        "values": values, "gpo_values": gpo_values, "key_last_write_time": timestamp,
                    }, timestamp=timestamp))
    return records


def _parse_cached_shell_extensions(registry, computer_name: Optional[str], user: Optional[str],
                                   source_path: str) -> list[dict]:
    # Value name "{extension CLSID} {interface IID} 0xMASK"; data holds a
    # FILETIME at offset 8, which cached.pl reports as the first load.
    key = _open_key(registry, _SHELL_EXT_CACHED_PATH)
    if key is None:
        return []
    key_time = _key_timestamp(key)
    records: list[dict] = []
    try:
        values = list(key.values())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate values under %s: %s", _SHELL_EXT_CACHED_PATH, exc)
        return []
    for v in values:
        try:
            name, raw = v.name(), v.raw_data()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a value under %s: %s", _SHELL_EXT_CACHED_PATH, exc)
            continue
        parts = name.split(None, 2)
        interface = parts[1] if len(parts) > 1 else None
        first_load = _filetime_to_iso(raw[8:16]) if len(raw) >= 16 else None
        records.append(_record("autostart:shell_extension_cached", computer_name, user, source_path, {
            "key_path": _SHELL_EXT_CACHED_PATH, "value_name": name,
            "clsid": parts[0] if parts else None, "interface_iid": interface,
            "interface_name": _CACHED_INTERFACES.get((interface or "").upper()),
            "mask": parts[2] if len(parts) > 2 else None, "first_load_time": first_load,
            "raw_hex": raw.hex(), "key_last_write_time": key_time,
        }, timestamp=first_load or key_time, timestamp_desc="First Load" if first_load else None))
    return records


def _parse_multimedia_other(registry, computer_name: Optional[str], user: Optional[str],
                            source_path: str) -> list[dict]:
    key = _open_key(registry, _MULTIMEDIA_OTHER_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    timestamp = _key_timestamp(key)
    return [_record("autostart:multimedia_other", computer_name, user, source_path, {
        "key_path": _MULTIMEDIA_OTHER_PATH, "values": values, "key_last_write_time": timestamp,
    }, timestamp=timestamp)]


def _parse_langbar_addins(registry, computer_name: Optional[str], user: Optional[str],
                          source_path: str) -> list[dict]:
    key = _open_key(registry, _LANGBAR_ADDIN_PATH)
    if key is None:
        return []
    records: list[dict] = []
    for sub in _subkeys(key, _LANGBAR_ADDIN_PATH):
        values = {v["name"]: v["value"] for v in _dump_key_values(sub)}
        timestamp = _key_timestamp(sub)
        records.append(_record("autostart:langbar_addin", computer_name, user, source_path, {
            "key_path": f"{_LANGBAR_ADDIN_PATH}\\{sub.name()}", "addin": sub.name(),
            "FilePath": values.get("FilePath"), "Enable": values.get("Enable"),
            "values": values, "key_last_write_time": timestamp,
        }, timestamp=timestamp))
    return records


def _parse_osversion_value(registry, computer_name: Optional[str], user: Optional[str],
                           source_path: str) -> list[dict]:
    key = _open_key(registry, _OSVERSION_KEY_PATH)
    if key is None:
        return []
    try:
        value = key.value("OSVersion").value()
    except Registry.RegistryValueNotFoundException:
        return []
    timestamp = _key_timestamp(key)
    return [_record("autostart:osversion_value", computer_name, user, source_path, {
        "key_path": _OSVERSION_KEY_PATH, "OSVersion": value, "key_last_write_time": timestamp,
    }, timestamp=timestamp)]


def parse_hklm(
    software_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """SOFTWARE-hive autostart locations."""
    stats: dict = {"ok": False}
    registry = _open_hive(software_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(software_hive_path), str(software_hive_path))
    startup_approved = _build_startup_approved_map(registry, _STARTUP_APPROVED_LOCATIONS)
    records: list[dict] = []
    run_records = _parse_run_keys(registry, _RUN_KEY_LOCATIONS, startup_approved, computer_name, None, source_path)
    records += run_records
    records += _startup_approved_records(run_records, startup_approved, computer_name, None, source_path)
    records += _parse_winlogon(registry, computer_name, source_path)
    records += _parse_ifeo(registry, computer_name, source_path)
    records += _parse_active_setup(registry, computer_name, source_path)
    records += _parse_appinit_dlls(registry, computer_name, source_path)
    records += _parse_browser_helper_objects(registry, computer_name, source_path)
    records += _parse_flat_key(registry, _NETSH_HELPER_PATH, "autostart:netsh_helper_dll", computer_name, source_path)
    records += _parse_flat_key(registry, _DRIVERS32_PATH, "autostart:drivers32", computer_name, source_path)
    records += _parse_flat_key(registry, "Wow6432Node\\" + _DRIVERS32_PATH, "autostart:drivers32", computer_name, source_path)
    records += _parse_runonceex(registry, computer_name, source_path)
    records += _parse_appkeys(registry, _APPKEY_PATH, computer_name, None, source_path)
    records += _parse_shell_overlays(registry, computer_name, source_path)
    records += _parse_display_calibrator(registry, computer_name, source_path)
    records += _parse_gp_scripts(registry, _GP_SCRIPT_ROOTS, computer_name, None, source_path)
    records += _parse_subkey_generic_dump(
        registry, _APPV_RUNVIRTUAL_PATH, "autostart:appv_runvirtual", "app_id", computer_name, None, source_path,
    )

    stats = _build_stats(records, _HKLM_STAT_KEYS)
    return records, stats


def _parse_shell_folders(registry, computer_name: Optional[str], user: Optional[str], source_path: str) -> list[dict]:
    data: dict = {}
    timestamps: dict = {}
    for field_prefix, key_path in _SHELL_FOLDERS_PATHS:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        timestamps[field_prefix] = _key_timestamp(key)
        try:
            data[field_prefix] = key.value("Startup").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            data[field_prefix] = None
    if not data or not any(data.values()):
        return []
    primary_timestamp = timestamps.get("user_shell_folders") or timestamps.get("shell_folders")
    paths = dict(_SHELL_FOLDERS_PATHS)
    primary = "user_shell_folders" if timestamps.get("user_shell_folders") or "shell_folders" not in data else "shell_folders"
    return [_record(
        "autostart:startup_folder_path", computer_name, user, source_path,
        {
            "key_path": paths[primary],
            **data,
            "shell_folders_key_last_write_time": timestamps.get("shell_folders"),
            "user_shell_folders_key_last_write_time": timestamps.get("user_shell_folders"),
        },
        timestamp=primary_timestamp,
    )]


def _parse_runmru(registry, computer_name: Optional[str], user: Optional[str], source_path: str) -> list[dict]:
    """One event per RunMRU entry; MRUList's first letter is the most recent
    entry, the only one dated (by the key's last write)."""
    key = _open_key(registry, _RUNMRU_PATH)
    if key is None:
        return []
    try:
        mru_list = key.value("MRUList").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        mru_list = None
    newest = mru_list[0] if isinstance(mru_list, str) and mru_list else None

    key_last_write_time = _key_timestamp(key)
    records: list[dict] = []
    for v in _dump_key_values(key):
        if v["name"] in ("MRUList", "MRUListEx"):
            continue
        position = mru_list.find(v["name"]) if isinstance(mru_list, str) and len(v["name"]) == 1 else -1
        records.append(_record(
            "autostart:runmru", computer_name, user, source_path,
            {
                "key_path": _RUNMRU_PATH, "entry_name": v["name"], "command": v["value"], "mru_list_order": mru_list,
                "mru_position": position if position >= 0 else None,
                "key_last_write_time": key_last_write_time,
            },
            timestamp=key_last_write_time if v["name"] == newest else None,
        ))
    return records


def _parse_subkey_generic_dump(
    registry, key_path: str, artifact_type: str, id_field: str,
    computer_name: Optional[str], user: Optional[str], source_path: str,
) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate subkeys under %s: %s", key_path, exc)
        subkeys = []

    if not subkeys:
        values = _dump_key_values(key)
        if not values:
            return []
        key_last_write_time = _key_timestamp(key)
        return [_record(
            artifact_type, computer_name, user, source_path,
            {"key_path": key_path, "values": values, "key_last_write_time": key_last_write_time},
            timestamp=key_last_write_time,
        )]

    records: list[dict] = []
    values = _dump_key_values(key)
    if values:
        key_last_write_time = _key_timestamp(key)
        records.append(_record(
            artifact_type, computer_name, user, source_path,
            {"key_path": key_path, "values": values, "key_last_write_time": key_last_write_time},
            timestamp=key_last_write_time,
        ))
    for subkey in subkeys:
        try:
            name = subkey.name()
            timestamp = _key_timestamp(subkey)
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a subkey under %s: %s", key_path, exc)
            continue
        records.append(_record(
            artifact_type, computer_name, user, source_path,
            {id_field: name, "key_path": f"{key_path}\\{name}", "default_value": _default_value(subkey),
             "values": _dump_key_values(subkey), "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    return records


def _parse_user_load_run(registry, computer_name: Optional[str], user: Optional[str],
                         source_path: str) -> list[dict]:
    """The per-user Windows key's load and run values (load.pl)."""
    key = _open_key(registry, _USER_WINDOWS_PATH)
    if key is None:
        return []
    values = {v["name"].lower(): v["value"] for v in _dump_key_values(key)}
    if "load" not in values and "run" not in values:
        return []
    timestamp = _key_timestamp(key)
    return [_record("autostart:user_load_run", computer_name, user, source_path, {
        "key_path": _USER_WINDOWS_PATH, "load": values.get("load"), "run": values.get("run"),
        "key_last_write_time": timestamp,
    }, timestamp=timestamp)]


def parse_hkcu(
    ntuser_hive_path: Path,
    computer_name: Optional[str] = None,
    user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """One user's NTUSER.DAT autostart locations."""
    stats: dict = {"ok": False}
    registry = _open_hive(ntuser_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(ntuser_hive_path), str(ntuser_hive_path))
    startup_approved = _build_startup_approved_map(registry, _STARTUP_APPROVED_LOCATIONS_HKCU)
    records: list[dict] = []
    run_records = _parse_run_keys(registry, _RUN_KEY_LOCATIONS_HKCU, startup_approved, computer_name, user, source_path)
    records += run_records
    records += _startup_approved_records(run_records, startup_approved, computer_name, user, source_path)
    records += _parse_shell_folders(registry, computer_name, user, source_path)
    records += _parse_runmru(registry, computer_name, user, source_path)
    records += _parse_user_load_run(registry, computer_name, user, source_path)
    records += _parse_subkey_generic_dump(
        registry, "Software\\" + _APPV_RUNVIRTUAL_PATH, "autostart:appv_runvirtual", "app_id", computer_name, user, source_path,
    )
    records += _parse_subkey_generic_dump(
        registry, _PENDING_GPO_PATH, "autostart:pending_gpo", "gpo_id", computer_name, user, source_path,
    )
    records += _parse_appkeys(registry, "Software\\" + _APPKEY_PATH, computer_name, user, source_path)
    records += _parse_gp_scripts(registry, [_GP_SCRIPT_ROOT_HKCU], computer_name, user, source_path)
    records += _parse_cached_shell_extensions(registry, computer_name, user, source_path)
    records += _parse_multimedia_other(registry, computer_name, user, source_path)
    records += _parse_langbar_addins(registry, computer_name, user, source_path)
    records += _parse_osversion_value(registry, computer_name, user, source_path)

    stats = _build_stats(records, _HKCU_STAT_KEYS)
    return records, stats


def _parse_lsa(registry, control_set: int, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, f"ControlSet{control_set:03d}\\{_LSA_PATH}")
    if key is None:
        return []
    data = {}
    for value_name in _LSA_MULTI_SZ_VALUES:
        try:
            data[value_name.lower().replace(" ", "_")] = key.value(value_name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            data[value_name.lower().replace(" ", "_")] = None

    try:
        no_lm_hash = key.value("NoLMHash").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        no_lm_hash = None
    data["no_lm_hash"] = _flag(no_lm_hash)
    try:
        lm_compat = key.value("LMCompatibilityLevel").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        lm_compat = None
    data["lm_compatibility_level"] = lm_compat
    data["lm_compatibility_level_meaning"] = _LM_COMPATIBILITY_LEVELS.get(lm_compat) if lm_compat is not None else None

    if not any(v is not None for v in data.values()):
        return []
    key_last_write_time = _key_timestamp(key)
    data["key_path"] = f"ControlSet{control_set:03d}\\{_LSA_PATH}"
    data["key_last_write_time"] = key_last_write_time
    return [_record("autostart:lsa_security_packages", computer_name, None, source_path, data, timestamp=key_last_write_time)]


def _parse_security_providers(registry, control_set: int, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, f"ControlSet{control_set:03d}\\{_SECURITY_PROVIDERS_PATH}")
    if key is None:
        return []
    try:
        raw = key.value("SecurityProviders").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return []
    key_last_write_time = _key_timestamp(key)
    providers = [p.strip() for p in raw.split(",") if p.strip()] if isinstance(raw, str) else raw
    return [_record(
        "autostart:lsa_security_providers", computer_name, None, source_path,
        {"key_path": f"ControlSet{control_set:03d}\\{_SECURITY_PROVIDERS_PATH}", "security_providers": providers,
         "raw_value": raw, "key_last_write_time": key_last_write_time},
        timestamp=key_last_write_time,
    )]


def _parse_print_monitors(registry, control_set: int, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, f"ControlSet{control_set:03d}\\{_PRINT_MONITORS_PATH}")
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Print Monitors subkeys: %s", exc)
        return []

    records: list[dict] = []
    for subkey in subkeys:
        try:
            monitor_name = subkey.name()
            driver = {v["name"]: v["value"] for v in _dump_key_values(subkey)}.get("Driver")
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a Print Monitors subkey: %s", exc)
            continue
        key_last_write_time = _key_timestamp(subkey)
        records.append(_record(
            "autostart:print_monitor_dll", computer_name, None, source_path,
            {"key_path": f"ControlSet{control_set:03d}\\{_PRINT_MONITORS_PATH}\\{monitor_name}",
             "monitor_name": monitor_name, "driver": driver, "key_last_write_time": key_last_write_time},
            timestamp=key_last_write_time,
        ))
    return records


def _parse_pending_file_rename(registry, control_set: int, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, f"ControlSet{control_set:03d}\\{_SESSION_MANAGER_PATH}")
    if key is None:
        return []
    try:
        entries = key.value("PendingFileRenameOperations").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return []
    if not entries:
        return []
    key_last_write_time = _key_timestamp(key)
    records: list[dict] = []
    for i in range(0, len(entries) - 1, 2):
        records.append(_record(
            "autostart:pending_file_rename", computer_name, None, source_path,
            {"key_path": f"ControlSet{control_set:03d}\\{_SESSION_MANAGER_PATH}",
             "source_path": entries[i], "destination_path": entries[i + 1] or None,
             "operation": "delete_on_reboot" if not entries[i + 1] else "rename_on_reboot",
             "key_last_write_time": key_last_write_time},
            timestamp=key_last_write_time,
        ))
    return records


def _parse_network_provider_order(registry, control_set: int, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, f"ControlSet{control_set:03d}\\{_NETWORK_PROVIDER_ORDER_PATH}")
    if key is None:
        return []
    try:
        raw = key.value("ProviderOrder").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return []
    key_last_write_time = _key_timestamp(key)
    order = [p.strip() for p in raw.split(",") if p.strip()] if isinstance(raw, str) else raw
    return [_record(
        "autostart:network_provider_order", computer_name, None, source_path,
        {"key_path": f"ControlSet{control_set:03d}\\{_NETWORK_PROVIDER_ORDER_PATH}", "provider_order": order,
         "raw_value": raw, "key_last_write_time": key_last_write_time},
        timestamp=key_last_write_time,
    )]


def _parse_boot_execute(registry, control_set: int, computer_name: Optional[str], source_path: str) -> list[dict]:
    key = _open_key(registry, f"ControlSet{control_set:03d}\\{_SESSION_MANAGER_PATH}")
    if key is None:
        return []
    try:
        entries = key.value("BootExecute").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return []
    if not entries:
        return []
    key_last_write_time = _key_timestamp(key)
    return [_record(
        "autostart:boot_execute", computer_name, None, source_path,
        {"key_path": f"ControlSet{control_set:03d}\\{_SESSION_MANAGER_PATH}", "boot_execute": list(entries),
         "key_last_write_time": key_last_write_time},
        timestamp=key_last_write_time,
    )]


def _parse_terminal_services(registry, control_set: int, computer_name: Optional[str], source_path: str) -> list[dict]:
    ts_key = _open_key(registry, f"ControlSet{control_set:03d}\\{_TERMINAL_SERVER_PATH}")
    rdp_key = _open_key(registry, f"ControlSet{control_set:03d}\\{_RDP_TCP_PATH}")
    if ts_key is None and rdp_key is None:
        return []

    ts_timestamp = _key_timestamp(ts_key) if ts_key is not None else None
    rdp_timestamp = _key_timestamp(rdp_key) if rdp_key is not None else None

    deny_connections = None
    if ts_key is not None:
        try:
            deny_connections = ts_key.value("fDenyTSConnections").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            pass

    port_number = None
    if rdp_key is not None:
        try:
            port_number = rdp_key.value("PortNumber").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            pass

    if deny_connections is None and port_number is None:
        return []
    return [_record(
        "autostart:terminal_services", computer_name, None, source_path,
        {
            "key_path": f"ControlSet{control_set:03d}\\{_RDP_TCP_PATH if rdp_timestamp or ts_key is None else _TERMINAL_SERVER_PATH}",
            "deny_ts_connections": _flag(deny_connections),
            "rdp_enabled": (not _flag(deny_connections)) if deny_connections is not None else None,
            "rdp_port": port_number,
            "terminal_server_key_last_write_time": ts_timestamp,
            "rdp_tcp_key_last_write_time": rdp_timestamp,
        },
        timestamp=rdp_timestamp or ts_timestamp,
    )]


def parse_system(
    system_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """SYSTEM-hive autostart locations."""
    stats: dict = {"ok": False}
    registry = _open_hive(system_hive_path)
    if registry is None:
        return [], stats

    control_set = _get_current_control_set(registry)
    if control_set is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(system_hive_path), str(system_hive_path))
    cs = f"ControlSet{control_set:03d}"
    records: list[dict] = []
    records += _parse_flat_key(registry, f"{cs}\\{_APPCERT_DLLS_PATH}", "autostart:appcert_dll", computer_name, source_path)
    records += _parse_lsa(registry, control_set, computer_name, source_path)
    records += _parse_security_providers(registry, control_set, computer_name, source_path)
    records += _parse_print_monitors(registry, control_set, computer_name, source_path)
    records += _parse_pending_file_rename(registry, control_set, computer_name, source_path)
    records += _parse_flat_key(registry, f"{cs}\\{_KNOWN_DLLS_PATH}", "autostart:known_dll", computer_name, source_path)
    records += _parse_network_provider_order(registry, control_set, computer_name, source_path)
    records += _parse_boot_execute(registry, control_set, computer_name, source_path)
    records += _parse_subkey_generic_dump(
        registry, f"{cs}\\{_SYSTEM_LOOKUP_PATH}", "autostart:systemlookup", "subkey_name",
        computer_name, None, source_path,
    )
    records += _parse_flat_key(registry, _SVCHOST_GROUPS_PATH, "autostart:svchost_group", computer_name, source_path)
    records += _parse_terminal_services(registry, control_set, computer_name, source_path)

    stats = _build_stats(records, _SYSTEM_STAT_KEYS, control_set=control_set)
    return records, stats


def run(
    software_hive_path: Optional[Path],
    user_profiles: Optional[dict] = None,
    computer_name: Optional[str] = None,
    system_hive_path: Optional[Path] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """All hives. `user_profiles`: {user_name: {"ntuser_hive": Path}}. Never raises."""
    all_records: list[dict] = []
    total_stats: dict = {"ok": False, "users_checked": 0}

    if software_hive_path is not None:
        records, stats = parse_hklm(software_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            _merge_stats(total_stats, stats)

    if system_hive_path is not None:
        records, stats = parse_system(system_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            _merge_stats(total_stats, stats)

    for user_name, paths in (user_profiles or {}).items():
        ntuser = paths.get("ntuser_hive")
        if ntuser is None:
            continue
        records, stats = parse_hkcu(ntuser, computer_name=computer_name, user=user_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            total_stats["users_checked"] += 1
            _merge_stats(total_stats, stats)

    return all_records, total_stats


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
    parser = argparse.ArgumentParser(description="Extract registry-based autostart/persistence locations.")
    parser.add_argument("--software-hive", type=Path, default=None)
    parser.add_argument("--system-hive", type=Path, default=None)
    parser.add_argument("--ntuser-hive", type=Path, default=None)
    parser.add_argument("--user", default=None)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)

    all_records = []
    if args.software_hive:
        records, stats = parse_hklm(args.software_hive, computer_name=args.comp_name)
        all_records.extend(records)
    if args.system_hive:
        records, stats = parse_system(args.system_hive, computer_name=args.comp_name)
        all_records.extend(records)
    if args.ntuser_hive:
        records, stats = parse_hkcu(args.ntuser_hive, computer_name=args.comp_name, user=args.user)
        all_records.extend(records)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](all_records, out)
    finally:
        if args.output:
            out.close()

    _summarize(len(all_records), [], args.output or "stdout")


if __name__ == "__main__":
    main()
