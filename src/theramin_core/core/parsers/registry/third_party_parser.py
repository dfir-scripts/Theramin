#!/usr/bin/env python3
r"""
third_party_parser.py
========================
Extracts the "third_party_tools_and_applications" registry entries
from this project's bundled registry artifact reference (theramin_core/core/
reference/windows_registry_artifacts_schema_v0.3.json) -- used as a
coverage checklist, not an extraction spec, same discipline as every
other category pass so far. This is the LARGEST category (40 entries)
and also the most uneven in relevance -- a genuine grab-bag mixing
real, high-value artifacts with software that has been dead for over
a decade.

SCOPE DECISIONS -- 11 of the 40 entries are explicitly NOT built here,
same "genuinely obsolete/negligible relevance to any system this
project would realistically target" reasoning already used for
Syscache.hve (execution_artifacts_parser.py) and WZCSVC
(network_parser.py):
  AOL Instant Messenger (defunct since 2017), Yahoo Messenger/pager
  (defunct since 2018), RealPlayer 6.0 (circa 2000), Ares P2P (long
  defunct), Blizzard/Warcraft III (a video game key; the reference's
  own text calls this "low forensic value -- confirms game
  installation" only), Privoxy, Odysseus Proxy (both niche/rare tools
  essentially never seen in real engagements), ImgBurn, Legacy
  Scheduling Agent (explicitly NT4-era, predates Task Scheduler
  entirely), Disk Defragmenter/Dfrg and Tracing/Logging Configuration (the
  reference's OWN text calls both "low"/"rarely relevant").

One entry, "External Device Management (EMDMgmt)," is a real,
well-documented artifact (ReadyBoost device history) but is a USB/
removable-media artifact, not a third-party-tool one -- added to
usb_devices_parser.py instead of built here, matching this project's
"each real distinct source gets its own home" convention.

The remaining 28 are extracted. LANDesk Management Suite's software
monitoring log and logon history are decoded as RegRipper's landesk.pl
and landesk_tln.pl (H. Carvey, Don C. Weber) read them. Confidence varies genuinely by
artifact -- reflected directly in the approach per function, same
posture as every other parser here: named-value/MRU reads where the
structure is long-documented (WinRAR's ArcHistory family, Sysinternals
EulaAccepted, ODBC data sources, Event Log service config, DCOM RPC
Internet ports, SQL Server LastConnect, WAB DLLPath, System Restore's
DisableSR), a single shared generic verbatim dump for the rest -- most
third-party tools' registry footprints are not documented at the
value-name level with any real confidence, and guessing would violate
this project's core verification discipline just as much for "CCleaner
stores its cleaning history under value X" as for a binary format.

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("third_party_parser")
SOURCE_TOOL = "third_party_parser.py"

# --- NTUSER.DAT: generic verbatim dump (own values + immediate subkey names) ---
_NTUSER_GENERIC_TARGETS = [
    ("thirdparty:winzip_config", r"Software\Nico Mak Computing\WinZip"),
    ("thirdparty:sevenzip_config", r"Software\7-Zip"),
    ("thirdparty:ccleaner_config", r"Software\Piriform\CCleaner"),
    ("thirdparty:vmware_player_config", r"Software\VMware Inc.\VMware Player\VMplayer"),
    ("thirdparty:revo_uninstaller_config", r"Software\VS Revo Group\Revo Uninstaller Pro\Uninstaller"),
    ("thirdparty:eraser_config", r"Software\Eraser\Eraser 6"),
    ("thirdparty:java_plugin_config", r"Software\JavaSoft\Java Plug-in"),
]

# --- SOFTWARE: generic verbatim dump ---
_SOFTWARE_GENERIC_TARGETS = [
    ("thirdparty:wbem_cimom_config", r"Microsoft\WBEM\CIMOM"),
    ("thirdparty:wbem_wdm_config", r"Microsoft\WBEM\WDM"),
    ("thirdparty:windows_backup_target_device", r"Microsoft\Windows\CurrentVersion\WindowsBackup\ScheduleParams\TargetDevice"),
    ("thirdparty:windows_backup_status", r"Microsoft\Windows\CurrentVersion\WindowsBackup\Status"),
    ("thirdparty:spp_licensing_clients", r"Microsoft\Windows NT\CurrentVersion\SPP\Clients"),
    ("thirdparty:mrt_config", r"Microsoft\RemovalTools\MRT"),
    ("thirdparty:regidlebackup_task_cache", r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows\Registry\RegIdleBackup"),
]

_WINRAR_ARCHISTORY_PATH = r"Software\WinRAR\ArcHistory"
_WINRAR_DIALOG_ARCNAME_PATH = r"Software\WinRAR\DialogEditHistory\ArcName"
_WINRAR_DIALOG_EXTRPATH_PATH = r"Software\WinRAR\DialogEditHistory\ExtrPath"
_SYSINTERNALS_PATH = r"Software\SysInternals"
_ACROBAT_READER_ROOT_PATH = r"Software\Adobe\Acrobat Reader"
_FOXIT_ROOT_PATH = r"Software\Foxit Software"
_WAB_DLLPATH_PATH = r"Microsoft\WAB\DLLPath"
_SQL_LAST_CONNECT_PATH = r"Microsoft\MSSQLServer\Client\SuperSocketNetLib\LastConnect"
_DCOM_RPC_INTERNET_PATH = r"Microsoft\Rpc\Internet"
_SYSTEM_RESTORE_PATH = r"Microsoft\Windows NT\CurrentVersion\SystemRestore"
_WINEVT_CHANNELS_PATH = r"Microsoft\Windows\CurrentVersion\WINEVT\Channels"

_ODBC_INI_PATH = r"ODBC\ODBC.INI\ODBC Data Sources"
_NTDS_PATH = r"Services\NTDS"
_EVENTLOG_SERVICE_PATH = r"Services\Eventlog"
# SOFTWARE-hive keys (RegRipper wow64.pl and licenses.pl read both from SOFTWARE).
_WOW64_PATHS = [("thirdparty:wow64_x86_config", r"Microsoft\WOW64\x86"),
                ("thirdparty:wow64_arm_config", r"Microsoft\WOW64\arm")]
_LICENSES_PATH = "Licenses"
# 7-Zip history lists (REG_BINARY, NUL-separated UTF-16LE), as RegRipper's
# sevenzip.pl reads them, under both the native and Wow6432Node keys.
_SEVENZIP_ROOTS = [r"Software\7-Zip", r"Software\Wow6432Node\7-Zip"]
_SEVENZIP_LISTS = [("Compression", "ArcHistory"), ("Extraction", "PathHistory"),
                   ("FM", "CopyHistory"), ("FM", "FolderHistory")]
# WinZip MRU subkeys read by RegRipper's winzip.pl.
_WINZIP_PATH = r"Software\Nico Mak Computing\WinZip"
_WINZIP_LISTS = ["extract", "filemenu", r"mru\archives"]

# LANDesk keys and MonitorLog values, from RegRipper's landesk.pl.
_LANDESK_ROOTS = ["LANDesk", r"Wow6432Node\LANDesk"]
_LANDESK_MONITOR_LOG = r"ManagementSuite\WinClient\SoftwareMonitoring\MonitorLog"
_LANDESK_LOGONS = r"Inventory\LogonHistory\Logons"
_LANDESK_TIMES = [("First Started", "first_started"), ("Last Started", "last_started")]
_LANDESK_DURATIONS = [("Last Duration", "last_duration_seconds"),
                      ("Current Duration", "current_duration_seconds"),
                      ("Total Duration", "total_duration_seconds")]

_FOXIT_NAME_RE = re.compile(r"^Foxit Reader", re.IGNORECASE)
_ADOBE_VERSION_RE = re.compile(r"^\d")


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
    """Generic 'every value under this key, verbatim' dump -- duplicated
    in every parser here (no cross-parser utils module)."""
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


def _safe_name(key) -> Optional[str]:
    try:
        return key.name()
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read a registry key's name: %s", exc)
        return None


def _safe_timestamp(key) -> Optional[str]:
    """Key LastWriteTime -- same convention as services_parser.py/
    execution_artifacts_parser.py/user_activity_parser.py: no per-value
    timestamp exists for a raw config dump, so the key's own LastWrite
    is the closest real timestamp available."""
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read timestamp for %s: %s", key.path(), exc)
        return None


# Records of something a user did (MRU/history lists, a tool run, a
# server connected to); everything else here is configuration (see
# docs/REFERENCE.md, "A record's shape").
_EVENT_TYPES = {
    "thirdparty:winrar_archive_history", "thirdparty:winrar_dialog_arcname_history",
    "thirdparty:winrar_dialog_extract_path_history", "thirdparty:sevenzip_history",
    "thirdparty:winzip_history", "thirdparty:sysinternals_tool_usage",
    "thirdparty:adobe_reader_recent_files", "thirdparty:sql_server_last_connect",
    "thirdparty:landesk_program_event", "thirdparty:landesk_logon",
}


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict, timestamp=None,
            timestamp_desc: Optional[str] = None) -> dict:
    """A timestamp passed without timestamp_desc is a key's last write."""
    if timestamp is None and data.get("key_last_write_time"):
        timestamp = data["key_last_write_time"]
        timestamp_desc = None
    return {
        "timestamp": timestamp,
        "timestamp_desc": (timestamp_desc or "Key Last Written") if timestamp else None,
        "kind": "event" if artifact_type in _EVENT_TYPES else "config",
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": user,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


def _named_values(key, names: list[str]) -> dict:
    data: dict = {}
    for name in names:
        try:
            data[name] = key.value(name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            data[name] = None
    return data


def _generic_dump_record(registry, key_path: str, artifact_type: str, user, computer_name, source_path: str) -> list[dict]:
    """Shallow verbatim dump (this key's own values + immediate subkey
    names, not deep recursion) -- the shared shape for every low-
    confidence third-party-tool artifact in this module."""
    key = _open_key(registry, key_path)
    if key is None:
        return []
    values = _dump_key_values(key)
    try:
        subkey_names = [_safe_name(s) for s in key.subkeys()]
        subkey_names = [n for n in subkey_names if n is not None]
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate subkeys under %s: %s", key_path, exc)
        subkey_names = []
    if not values and not subkey_names:
        return []
    timestamp = _safe_timestamp(key)
    data = {"key_path": key_path, "values": values, "subkey_names": subkey_names, "key_last_write_time": timestamp}
    return [_record(artifact_type, computer_name, user, source_path, data, timestamp=timestamp)]


def _flat_mru_dump(registry, key_path: str, artifact_type: str, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    timestamp = _safe_timestamp(key)
    return [
        _record(artifact_type, computer_name, user, source_path,
                {"key_path": key_path, "entry_name": v["name"], "value": v["value"], "key_last_write_time": timestamp},
                timestamp=timestamp)
        for v in _dump_key_values(key)
        if v["name"] not in ("MRUList", "MRUListEx")
    ]


def _utf16_list(raw) -> list[str]:
    if isinstance(raw, str):
        return [raw] if raw else []
    if not isinstance(raw, (bytes, bytearray)):
        return []
    return [e for e in raw.decode("utf-16-le", errors="replace").split("\x00") if e]


def _parse_sevenzip(registry, user, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    for root in _SEVENZIP_ROOTS:
        for subkey_name, value_name in _SEVENZIP_LISTS:
            key = _open_key(registry, f"{root}\\{subkey_name}")
            if key is None:
                continue
            entries = _utf16_list(_named_values(key, [value_name])[value_name])
            if not entries:
                continue
            timestamp = _safe_timestamp(key)
            records.append(_record(
                "thirdparty:sevenzip_history", computer_name, user, source_path,
                {"key_path": f"{root}\\{subkey_name}", "list": value_name, "entries": entries,
                 "key_last_write_time": timestamp},
            ))
        fm = _open_key(registry, f"{root}\\FM")
        panel = _named_values(fm, ["PanelPath0", "PanelPath1"]) if fm is not None else {}
        if any(panel.values()):
            records.append(_record(
                "thirdparty:sevenzip_config", computer_name, user, source_path,
                {"key_path": f"{root}\\FM", **panel, "key_last_write_time": _safe_timestamp(fm)},
            ))
    return records


def _parse_winzip(registry, user, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    for list_name in _WINZIP_LISTS:
        key = _open_key(registry, f"{_WINZIP_PATH}\\{list_name}")
        if key is None:
            continue
        timestamp = _safe_timestamp(key)
        for v in _dump_key_values(key):
            if v["name"] in ("MRUList", "MRUListEx"):
                continue
            records.append(_record(
                "thirdparty:winzip_history", computer_name, user, source_path,
                {"key_path": f"{_WINZIP_PATH}\\{list_name}", "list": list_name, "entry_name": v["name"],
                 "value": v["value"], "key_last_write_time": timestamp},
            ))
    return records


# ---------------------------------------------------------------------------
# NTUSER.DAT (per-user)
# ---------------------------------------------------------------------------

def _parse_winrar(registry, user, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    records += _flat_mru_dump(registry, _WINRAR_ARCHISTORY_PATH, "thirdparty:winrar_archive_history", user, computer_name, source_path)
    records += _flat_mru_dump(registry, _WINRAR_DIALOG_ARCNAME_PATH, "thirdparty:winrar_dialog_arcname_history", user, computer_name, source_path)
    records += _flat_mru_dump(registry, _WINRAR_DIALOG_EXTRPATH_PATH, "thirdparty:winrar_dialog_extract_path_history", user, computer_name, source_path)
    # Top-level WinRAR key's own direct values (install/config info),
    # separate from the MRU subkeys above -- covers the reference's
    # second "WinRAR / WinZip Installed Software" entry, which cites
    # the same Software\WinRAR key.
    records += _generic_dump_record(registry, r"Software\WinRAR", "thirdparty:winrar_config", user, computer_name, source_path)
    return records


def _parse_sysinternals(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _SYSINTERNALS_PATH)
    if key is None:
        return []
    try:
        tool_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Sysinternals subkeys: %s", exc)
        return []
    records: list[dict] = []
    for sub in tool_subkeys:
        tool_name = _safe_name(sub)
        if tool_name is None:
            continue
        try:
            eula_accepted = sub.value("EulaAccepted").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            eula_accepted = None
        timestamp = _safe_timestamp(sub)
        records.append(_record(
            "thirdparty:sysinternals_tool_usage", computer_name, user, source_path,
            {"key_path": f"{_SYSINTERNALS_PATH}\\{tool_name}", "tool_name": tool_name, "eula_accepted": bool(eula_accepted) if eula_accepted is not None else None,
             "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    return records


def _parse_adobe_reader_recent(registry, user, computer_name, source_path: str) -> list[dict]:
    root = _open_key(registry, _ACROBAT_READER_ROOT_PATH)
    if root is None:
        return []
    try:
        version_subkeys = [s for s in root.subkeys() if _ADOBE_VERSION_RE.match(_safe_name(s) or "")]
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Acrobat Reader version subkeys: %s", exc)
        return []
    records: list[dict] = []
    for version_key in version_subkeys:
        version = _safe_name(version_key)
        try:
            recent_key = version_key.subkey("AVGeneral").subkey("cRecentFiles")
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        timestamp = _safe_timestamp(recent_key)
        records.append(_record(
            "thirdparty:adobe_reader_recent_files", computer_name, user, source_path,
            {"key_path": f"{_ACROBAT_READER_ROOT_PATH}\\{version}\\AVGeneral\\cRecentFiles", "version": version,
             "values": _dump_key_values(recent_key), "subkey_names": [_safe_name(s) for s in _safe_subkeys(recent_key)],
             "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    return records


def _safe_subkeys(key) -> list:
    try:
        return list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate subkeys under %s: %s", key.path(), exc)
        return []


def _parse_foxit_reader_recent(registry, user, computer_name, source_path: str) -> list[dict]:
    root = _open_key(registry, _FOXIT_ROOT_PATH)
    if root is None:
        return []
    records: list[dict] = []
    for sub in _safe_subkeys(root):
        name = _safe_name(sub)
        if name is None or not _FOXIT_NAME_RE.match(name):
            continue
        timestamp = _safe_timestamp(sub)
        records.append(_record(
            "thirdparty:foxit_reader_config", computer_name, user, source_path,
            {"key_path": f"{_FOXIT_ROOT_PATH}\\{name}", "product_key": name, "values": _dump_key_values(sub), "subkey_names": [_safe_name(s) for s in _safe_subkeys(sub)],
             "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    return records


def parse_ntuser(
    ntuser_hive_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses the per-user (NTUSER.DAT) artifacts in this category. Never raises."""
    stats: dict = {"ok": False}
    registry = _open_hive(ntuser_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(ntuser_hive_path), str(ntuser_hive_path))
    records: list[dict] = []
    records += _parse_winrar(registry, user, computer_name, source_path)
    records += _parse_sysinternals(registry, user, computer_name, source_path)
    records += _parse_adobe_reader_recent(registry, user, computer_name, source_path)
    records += _parse_foxit_reader_recent(registry, user, computer_name, source_path)
    records += _parse_sevenzip(registry, user, computer_name, source_path)
    records += _parse_winzip(registry, user, computer_name, source_path)
    for artifact_type, key_path in _NTUSER_GENERIC_TARGETS:
        records += _generic_dump_record(registry, key_path, artifact_type, user, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


# ---------------------------------------------------------------------------
# SOFTWARE
# ---------------------------------------------------------------------------

def _parse_wab(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _WAB_DLLPATH_PATH)
    if key is None:
        return []
    try:
        dll_path = key.value("(default)").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        try:
            dll_path = key.value("").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            return []
    if not dll_path:
        return []
    timestamp = _safe_timestamp(key)
    return [_record("thirdparty:windows_address_book", computer_name, None, source_path, {"key_path": _WAB_DLLPATH_PATH, "dll_path": dll_path, "key_last_write_time": timestamp},
                    timestamp=timestamp)]


def _parse_sql_last_connect(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _SQL_LAST_CONNECT_PATH)
    if key is None:
        return []
    try:
        last_server = key.value("(default)").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        try:
            last_server = key.value("").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            return []
    if not last_server:
        return []
    timestamp = _safe_timestamp(key)
    return [_record("thirdparty:sql_server_last_connect", computer_name, None, source_path, {"key_path": _SQL_LAST_CONNECT_PATH, "last_server": last_server, "key_last_write_time": timestamp},
                    timestamp=timestamp)]


def _parse_dcom_rpc_internet(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _DCOM_RPC_INTERNET_PATH)
    if key is None:
        return []
    data = _named_values(key, ["Ports", "PortsInternetAvailable", "UseInternetPorts"])
    if not any(v is not None for v in data.values()):
        return []
    timestamp = _safe_timestamp(key)
    data["key_path"] = _DCOM_RPC_INTERNET_PATH
    data["key_last_write_time"] = timestamp
    return [_record("thirdparty:dcom_rpc_internet_config", computer_name, None, source_path, data, timestamp=timestamp)]


def _parse_system_restore(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _SYSTEM_RESTORE_PATH)
    if key is None:
        return []
    data = _named_values(key, ["DisableSR", "RPGlobalInterval", "RPLifeInterval"])
    if not any(v is not None for v in data.values()):
        return []
    timestamp = _safe_timestamp(key)
    data["key_path"] = _SYSTEM_RESTORE_PATH
    data["key_last_write_time"] = timestamp
    return [_record("thirdparty:system_restore_config", computer_name, None, source_path, data, timestamp=timestamp)]


def _parse_winevt_channels(registry, computer_name, source_path: str) -> list[dict]:
    """Existence-level listing (channel names only), not a per-channel
    deep dump -- this key can register dozens/hundreds of application
    channels; the well-known, individually-configured OS channels are
    already covered by _parse_eventlog_service below."""
    key = _open_key(registry, _WINEVT_CHANNELS_PATH)
    if key is None:
        return []
    channel_names = [_safe_name(s) for s in _safe_subkeys(key)]
    channel_names = [n for n in channel_names if n is not None]
    if not channel_names:
        return []
    timestamp = _safe_timestamp(key)
    return [_record("thirdparty:winevt_registered_channels", computer_name, None, source_path, {"key_path": _WINEVT_CHANNELS_PATH, "channel_names": channel_names, "key_last_write_time": timestamp},
                    timestamp=timestamp)]


def _qword(raw) -> Optional[int]:
    if isinstance(raw, int):
        return raw
    if isinstance(raw, (bytes, bytearray)) and len(raw) >= 8:
        return struct.unpack_from("<Q", raw)[0]
    return None


def _landesk_filetime(raw) -> Optional[str]:
    if isinstance(raw, datetime):
        return raw.strftime("%Y-%m-%dT%H:%M:%SZ")
    ft = _qword(raw)
    if not ft:
        return None
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except OverflowError:
        return None


def _parse_landesk(registry, computer_name, source_path: str) -> list[dict]:
    r"""MonitorLog: one subkey per monitored program; First/Last Started are
    FILETIMEs, durations 100 ns counts. "Current User" belongs to Last
    Started (landesk_tln.pl). LogonHistory\Logons: value name a Unix epoch
    logon time, data the user."""
    records: list[dict] = []
    for root in _LANDESK_ROOTS:
        key_path = f"{root}\\{_LANDESK_MONITOR_LOG}"
        key = _open_key(registry, key_path)
        for sub in _safe_subkeys(key) if key is not None else []:
            program = _safe_name(sub)
            raw = _named_values(sub, [n for n, _ in _LANDESK_TIMES + _LANDESK_DURATIONS] + ["Total Runs", "Current User"])
            timestamp = _safe_timestamp(sub)
            data = {"key_path": f"{key_path}\\{program}", "program": program}
            for name, field in _LANDESK_TIMES:
                data[field] = _landesk_filetime(raw[name])
            for name, field in _LANDESK_DURATIONS:
                count = _qword(raw[name])
                data[field] = count / 10_000_000 if count is not None else None
            data["total_runs"] = raw["Total Runs"]
            data["current_user"] = raw["Current User"]
            data["values"] = _dump_key_values(sub)
            data["key_last_write_time"] = timestamp
            records.append(_record("thirdparty:landesk_monitored_program", computer_name, None, source_path, data))
            for name, field in _LANDESK_TIMES:
                if data[field]:
                    records.append(_record(
                        "thirdparty:landesk_program_event", computer_name,
                        data["current_user"] if field == "last_started" else None, source_path,
                        {"key_path": data["key_path"], "program": program, "total_runs": data["total_runs"],
                         "last_duration_seconds": data["last_duration_seconds"] if field == "last_started" else None,
                         "key_last_write_time": timestamp},
                        timestamp=data[field], timestamp_desc=name,
                    ))
        key_path = f"{root}\\{_LANDESK_LOGONS}"
        key = _open_key(registry, key_path)
        if key is None:
            continue
        timestamp = _safe_timestamp(key)
        for v in _dump_key_values(key):
            logon = None
            if re.fullmatch(r"\d+", v["name"] or ""):
                try:
                    logon = datetime.fromtimestamp(int(v["name"]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                except (OverflowError, OSError, ValueError):
                    logon = None
            records.append(_record(
                "thirdparty:landesk_logon", computer_name, v["value"] if isinstance(v["value"], str) else None,
                source_path,
                {"key_path": key_path, "value_name": v["name"], "value": v["value"], "logon_time": logon,
                 "key_last_write_time": timestamp},
                timestamp=logon, timestamp_desc="Logon" if logon else None,
            ))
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
    records += _parse_wab(registry, computer_name, source_path)
    records += _parse_sql_last_connect(registry, computer_name, source_path)
    records += _parse_dcom_rpc_internet(registry, computer_name, source_path)
    records += _parse_system_restore(registry, computer_name, source_path)
    records += _parse_winevt_channels(registry, computer_name, source_path)
    records += _parse_landesk(registry, computer_name, source_path)
    for artifact_type, key_path in _SOFTWARE_GENERIC_TARGETS + _WOW64_PATHS:
        records += _generic_dump_record(registry, key_path, artifact_type, None, computer_name, source_path)
    records += _generic_dump_record(registry, _LICENSES_PATH, "thirdparty:windows_software_licenses", None, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


# ---------------------------------------------------------------------------
# SYSTEM
# ---------------------------------------------------------------------------

def _get_current_control_set(registry) -> Optional[int]:
    """Same Select\\Current -> ControlSet00N resolution duplicated in
    every SYSTEM-hive parser here."""
    try:
        select = registry.open("Select")
        return select.value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return None


def _parse_odbc_data_sources(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_ODBC_INI_PATH}")
    if key is None:
        return []
    timestamp = _safe_timestamp(key)
    return [
        _record("thirdparty:odbc_data_source", computer_name, None, source_path, {"key_path": f"{cs}\\{_ODBC_INI_PATH}", "dsn_name": v["name"], "driver": v["value"]},
                timestamp=timestamp)
        for v in _dump_key_values(key)
    ]


def _parse_eventlog_service(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_EVENTLOG_SERVICE_PATH}")
    if key is None:
        return []
    records: list[dict] = []
    for sub in _safe_subkeys(key):
        channel = _safe_name(sub)
        if channel is None:
            continue
        data = _named_values(sub, ["MaxSize", "Retention", "AutoBackupLogFiles", "File"])
        if not any(v is not None for v in data.values()):
            continue
        timestamp = _safe_timestamp(sub)
        records.append(_record("thirdparty:eventlog_channel_config", computer_name, None, source_path, {"key_path": f"{cs}\\{_EVENTLOG_SERVICE_PATH}\\{channel}", "channel": channel,
                                       "key_last_write_time": timestamp, **data}, timestamp=timestamp))
    return records


def parse_system(
    system_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses the SYSTEM-hive artifacts in this category. Never raises."""
    stats: dict = {"ok": False}
    registry = _open_hive(system_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(system_hive_path), str(system_hive_path))
    records: list[dict] = []
    control_set = _get_current_control_set(registry)
    if control_set is not None:
        cs = f"ControlSet00{control_set}"
        records += _parse_odbc_data_sources(registry, cs, computer_name, source_path)
        records += _parse_eventlog_service(registry, cs, computer_name, source_path)
        ntds = _generic_dump_record(registry, f"{cs}\\{_NTDS_PATH}", "thirdparty:ntds_config", None, computer_name, source_path)
        for rec in ntds:
            # DLL hook points RegRipper's ntds.pl reports (that plugin looks the
            # key up under Select instead of the root, so it never finds it).
            values = {v["name"]: v["value"] for v in rec["data"]["values"]}
            rec["data"]["LsaDbExtPt"] = values.get("LsaDbExtPt")
            rec["data"]["DirectoryServiceExtPt"] = values.get("DirectoryServiceExtPt")
        records += ntds

    if not records:
        return [], stats

    stats = {"ok": True, "total_records": len(records), "control_set": control_set}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(
    software_hive_path: Optional[Path], system_hive_path: Optional[Path] = None,
    user_profiles: Optional[dict] = None, computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """
    Entry point matching this project's other parsers' run() signature,
    but -- like autostart_parser.py/software_install_parser.py -- takes
    the whole user_profiles dict since the per-user artifacts need
    running once per user, not once per file.
    """
    all_records: list[dict] = []
    total_stats: dict = {"ok": False, "users_checked": 0}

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

    for user_name, paths in (user_profiles or {}).items():
        ntuser = paths.get("ntuser_hive")
        if ntuser is None:
            continue
        records, stats = parse_ntuser(ntuser, computer_name=computer_name, user=user_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            total_stats["users_checked"] += 1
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
    parser = argparse.ArgumentParser(description="Extract third-party tool/application registry entries (WinRAR, Sysinternals, ODBC, ...).")
    parser.add_argument("--software-hive", type=Path, default=None)
    parser.add_argument("--system-hive", type=Path, default=None)
    parser.add_argument("--ntuser-hive", type=Path, default=None)
    parser.add_argument("--user", default=None)
    parser.add_argument("--users-dir", type=Path, default=None,
                        help="Users folder: reads <user>/NTUSER.DAT for every profile")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)

    all_records = []
    problems = []
    if args.software_hive:
        records, stats = parse_software(args.software_hive, computer_name=args.comp_name)
        all_records.extend(records)
        if not stats["ok"]:
            problems.append(f"SOFTWARE hive could not be parsed: {args.software_hive}")
    if args.system_hive:
        records, stats = parse_system(args.system_hive, computer_name=args.comp_name)
        all_records.extend(records)
    ntuser_hives = [(args.ntuser_hive, args.user)] if args.ntuser_hive else []
    if args.users_dir:
        for profile in sorted(p for p in args.users_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            hive = next((f for f in profile.iterdir() if f.name.lower() == "ntuser.dat" and f.is_file()), None)
            if hive is not None:
                ntuser_hives.append((hive, profile.name))
    for hive, user in ntuser_hives:
        records, stats = parse_ntuser(hive, computer_name=args.comp_name, user=user)
        all_records.extend(records)
        if not stats["ok"]:
            problems.append(f"NTUSER.DAT could not be parsed: {hive}")

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in all_records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    _summarize(len(all_records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()
