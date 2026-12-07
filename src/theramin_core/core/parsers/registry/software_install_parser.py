#!/usr/bin/env python3
r"""
software_install_parser.py
=============================
Extracts the "software_installation_and_execution" registry entries
from this project's bundled registry artifact reference (theramin_core/core/
reference/windows_registry_artifacts_schema_v0.3.json) that AREN'T
already covered by an existing, dedicated parser -- used as a coverage
checklist, not an extraction spec, same discipline as every other
category pass so far. Of the reference's 11 entries, only "Amcache"
was already covered (amcache_parser.py, run and verified against real
data) -- skipped, not duplicated. The other 10 are new.

VERIFICATION -- MSI "compressed GUID" registry subkey names: MSI
ProductCodes/UpgradeCodes are stored as 32-hex-char registry subkey
names in a scrambled ("compressed") form, not the standard {8-4-4-4-12}
string. Getting the exact character-group reversal pattern wrong
produces a plausible-looking but WRONG GUID silently -- this was
independently verified against a real documented implementation
(the group-reversal pattern [8,4,4,2,2,2,2,2,2,2,2], applied to the
32 hex characters left to right, each group's characters reversed in
place) and confirmed by hand-tracing a real worked example from that
source before writing _decompress_msi_guid, not assumed from general
recollection of "MSI GUIDs are somehow scrambled."

FOUR DIFFERENT "install date" ENCODINGS live in this one category
alone -- worth calling out explicitly, matching this project's
existing "check which timestamp convention before assuming" practice
(SRUM and ActivitiesCache each use their own time encodings too):
  - Uninstall key's InstallDate: an 8-character SZ string "YYYYMMDD",
    not a binary timestamp at all.
  - CurrentVersion's InstallDate: a DWORD Unix epoch (seconds since
    1970), NOT a FILETIME -- easy to mis-decode as one, doesn't collide
    with real dates if misread but IS wrong (off by ~369 years).
  - CBS Packages' InstallTimeHigh/InstallTimeLow: a FILETIME, but
    split across two separate DWORD values that must be recombined
    ((high << 32) | low) before decoding -- reading either half alone
    is meaningless.
  - MSI InstallProperties' InstallDate: same "YYYYMMDD" SZ string
    convention as the Uninstall key.
Each is decoded with the function matching ITS OWN documented
encoding, not a single shared FILETIME helper applied everywhere.

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here.

SCOPE DECISIONS / hive-placement note: unlike several earlier passes,
most of this category's hive:[SOFTWARE, NTUSER.DAT] pairings check out
as genuinely real (per-user browser/MSI/shim-layer overrides are a
real Windows mechanism, not a reference error) -- EXCEPT "OS Version
Information," which has no real per-user concept; only SOFTWARE is
read for that one. ARPCache and Side-by-Side Assembly Cache are
extracted via a generic verbatim dump -- neither has a confidently-
documented value-name-level structure.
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

log = logging.getLogger("software_install_parser")
SOURCE_TOOL = "software_install_parser.py"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# --- SOFTWARE (+ some also read from NTUSER.DAT -- see per-function docstrings) ---
_UNINSTALL_PATHS = [
    ("HKLM", r"Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKLM_WOW6432Node", r"Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
]
_UNINSTALL_PATH_HKCU = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
_APPCOMPAT_CUSTOM_PATH = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom"
_APPCOMPAT_INSTALLEDSDB_PATH = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB"
_APPCOMPAT_LAYERS_PATHS = [r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
                           r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"]
_APPCOMPAT_LAYERS_PATH_HKCU = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
_COMPAT_ASSISTANT_PATH = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant"
_COMPAT_ASSISTANT_PATH_HKCU = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant"
_HTTP_HANDLER_PATH = r"Classes\HTTP\shell\open\command"
_HTTP_HANDLER_PATH_HKCU = r"Software\Classes\HTTP\shell\open\command"
_START_MENU_INTERNET_PATH = r"Clients\StartMenuInternet"
_START_MENU_INTERNET_PATH_HKCU = r"Software\Clients\StartMenuInternet"
_CLIENTS_PATH = r"Software\Clients"
_MSI_PRODUCTS_PATH = r"Classes\Installer\Products"
_MSI_PRODUCTS_PATH_HKCU = r"Software\Classes\Installer\Products"
_MSI_USERDATA_PATH = r"Microsoft\Windows\CurrentVersion\Installer\UserData"
_APP_PATHS_PATH = r"Microsoft\Windows\CurrentVersion\App Paths"
_APP_PATHS_PATH_HKCU = r"Software\Microsoft\Windows\CurrentVersion\App Paths"
_ARP_CACHE_PATH = r"Software\Microsoft\Windows\CurrentVersion\App Management\ARPCache"  # NTUSER.DAT
_OS_VERSION_PATHS = [r"Microsoft\Windows\CurrentVersion", r"Microsoft\Windows NT\CurrentVersion"]
_CBS_PACKAGES_PATH = r"Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages"
_SIDE_BY_SIDE_PATH = r"Microsoft\Windows\CurrentVersion\SideBySide"

# --- NTUSER.DAT (per-user) ---
_FILE_EXTS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"
# RegRipper susclient.pl, appassoc.pl
_WINDOWS_UPDATE_PATH = r"Microsoft\Windows\CurrentVersion\WindowsUpdate"
_APP_ASSOC_TOASTS_PATH = r"Software\Microsoft\Windows\CurrentVersion\ApplicationAssociationToasts"  # NTUSER.DAT


def _filetime_to_iso(value) -> Optional[str]:
    if isinstance(value, (bytes, bytearray)):
        value = struct.unpack("<Q", value[:8])[0] if len(value) >= 8 else None
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%dT%H:%M:%SZ")
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _unix_epoch_to_iso(value) -> Optional[str]:
    """CurrentVersion's InstallDate -- a DWORD Unix epoch, NOT a
    FILETIME. See module docstring."""
    if not isinstance(value, int) or not value:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _yyyymmdd_to_iso(value) -> Optional[str]:
    """Uninstall/MSI InstallProperties' InstallDate -- an 8-char SZ
    string "YYYYMMDD", not a binary timestamp. See module docstring."""
    if not isinstance(value, str) or len(value) != 8 or not value.isdigit():
        return None
    try:
        return datetime.strptime(value, "%Y%m%d").strftime("%Y-%m-%dT00:00:00Z")
    except ValueError:
        return None


# Verified against a real documented compress/decompress implementation
# -- see module docstring. Self-inverse: the same transform compresses
# and decompresses, since reversing a string twice restores it.
_MSI_GUID_GROUPS = [8, 4, 4, 2, 2, 2, 2, 2, 2, 2, 2]


def _decompress_msi_guid(compressed: str) -> Optional[str]:
    if len(compressed) != 32 or not all(c in "0123456789abcdefABCDEF" for c in compressed):
        return None
    parts = []
    pos = 0
    for size in _MSI_GUID_GROUPS:
        parts.append(compressed[pos:pos + size][::-1])
        pos += size
    hex_str = "".join(parts).upper()
    return f"{{{hex_str[0:8]}-{hex_str[8:12]}-{hex_str[12:16]}-{hex_str[16:20]}-{hex_str[20:32]}}}"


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


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


# Inventory and settings are config, timed by their key's last write; an
# install date or a compatibility-assistant entry is an event
# (docs/REFERENCE.md, "A record's shape").
_EVENT_TYPES = {"software:install_event", "software:compat_assistant_entry"}


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict, timestamp=None,
            timestamp_desc: Optional[str] = None) -> dict:
    if timestamp is None and data.get("key_last_write_time"):
        timestamp, timestamp_desc = data["key_last_write_time"], "Key Last Written"
    elif timestamp and not timestamp_desc:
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


def _install_event(source_type: str, name, when: Optional[str], desc: str, computer_name, user, source_path: str,
                   **extra) -> list[dict]:
    if not when:
        return []
    return [_record("software:install_event", computer_name, user, source_path,
                    {"source_type": source_type, "name": name, **extra}, timestamp=when, timestamp_desc=desc)]


def _named_values(key, names: list[str]) -> dict:
    data: dict = {}
    for name in names:
        try:
            data[name] = key.value(name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            data[name] = None
    return data


# ---------------------------------------------------------------------------
# Installed Programs (Uninstall registry)
# ---------------------------------------------------------------------------

def _parse_uninstall_key(key, hive_label: str, user, computer_name, source_path: str, key_path: str) -> list[dict]:
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Uninstall subkeys: %s", exc)
        return []
    records: list[dict] = []
    for sub in subkeys:
        try:
            product_key_name = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read an Uninstall subkey: %s", exc)
            continue
        data = _named_values(sub, [
            "DisplayName", "DisplayVersion", "Publisher", "InstallDate", "InstallLocation", "UninstallString",
        ])
        # Kept even without a DisplayName (Programs and Features hides those;
        # RegRipper uninstall.pl lists them by key name).
        install_date = _yyyymmdd_to_iso(data.get("InstallDate"))
        product_path = f"{key_path}\\{product_key_name}"
        records.append(_record(
            "software:installed_program", computer_name, user, source_path,
            {"key_path": product_path, "hive": hive_label, "product_key": product_key_name, **data,
             "install_date_iso": install_date, "key_last_write_time": _key_time(sub)},
        ))
        records += _install_event("software:installed_program", data.get("DisplayName") or product_key_name, install_date,
                                  "Install Date", computer_name, user, source_path, version=data.get("DisplayVersion"),
                                  key_path=product_path)
    return records


def _parse_installed_programs(registry, user, computer_name, source_path: str, hkcu: bool) -> list[dict]:
    records: list[dict] = []
    if hkcu:
        key = _open_key(registry, _UNINSTALL_PATH_HKCU)
        if key is not None:
            records += _parse_uninstall_key(key, "HKCU", user, computer_name, source_path, _UNINSTALL_PATH_HKCU)
    else:
        for hive_label, key_path in _UNINSTALL_PATHS:
            key = _open_key(registry, key_path)
            if key is not None:
                records += _parse_uninstall_key(key, hive_label, None, computer_name, source_path, key_path)
    return records


# ---------------------------------------------------------------------------
# AppCompat / Shim Database
# ---------------------------------------------------------------------------

def _parse_appcompat_custom(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _APPCOMPAT_CUSTOM_PATH)
    if key is None:
        return []
    try:
        exe_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate AppCompatFlags\\Custom: %s", exc)
        return []
    records: list[dict] = []
    for exe_key in exe_subkeys:
        try:
            exe_name = exe_key.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read an AppCompatFlags\\Custom subkey: %s", exc)
            continue
        try:
            sdb_guids = [s.name() for s in exe_key.subkeys()]
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate SDB GUIDs under %s: %s", exe_name, exc)
            sdb_guids = []
        records.append(_record(
            "software:appcompat_custom_shim", computer_name, None, source_path,
            {"key_path": f"{_APPCOMPAT_CUSTOM_PATH}\\{exe_name}", "executable": exe_name, "sdb_guids": sdb_guids,
             "key_last_write_time": _key_time(exe_key)},
        ))
    return records


def _parse_appcompat_installedsdb(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _APPCOMPAT_INSTALLEDSDB_PATH)
    if key is None:
        return []
    try:
        guid_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate AppCompatFlags\\InstalledSDB: %s", exc)
        return []
    records: list[dict] = []
    for sub in guid_subkeys:
        try:
            sdb_guid = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read an InstalledSDB subkey: %s", exc)
            continue
        data = _named_values(sub, ["DatabasePath", "DatabaseDescription", "DatabaseType", "DatabaseInstallTimeStamp"])
        installed = _filetime_to_iso(data.get("DatabaseInstallTimeStamp"))
        sdb_path = f"{_APPCOMPAT_INSTALLEDSDB_PATH}\\{sdb_guid}"
        records.append(_record(
            "software:appcompat_installed_sdb", computer_name, None, source_path,
            {"key_path": sdb_path, "sdb_guid": sdb_guid, **data, "install_time": installed,
             "key_last_write_time": _key_time(sub)},
        ))
        records += _install_event("software:appcompat_installed_sdb", data.get("DatabaseDescription"), installed,
                                  "Install Time", computer_name, None, source_path, sdb_guid=sdb_guid, key_path=sdb_path)
    return records


def _parse_appcompat_layers(registry, user, computer_name, source_path: str, key_paths: list) -> list[dict]:
    records: list[dict] = []
    for key_path in key_paths:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        key_time = _key_time(key)
        records += [
            _record(
                "software:appcompat_layer", computer_name, user, source_path,
                {"key_path": key_path, "executable_path": v["name"], "compatibility_flags": v["value"],
                 "key_last_write_time": key_time},
            )
            for v in _dump_key_values(key)
        ]
    return records


def _parse_compat_assistant(registry, user, computer_name, source_path: str,
                            base_path: str = _COMPAT_ASSISTANT_PATH_HKCU) -> list[dict]:
    """HKCU AppCompatFlags\\Compatibility Assistant\\Persisted and Store: one
    value per executable the Program Compatibility Assistant saw (RegRipper
    appcompatflags.pl, Zimmerman AppCompatFlags2). Store data holds a
    FILETIME at 0x2C per RegRipper only (Zimmerman lists Store values
    without decoding them), so it is labelled with its offset and the raw
    data is kept. RegRipper's powershellcore.pl reads the same lists from
    SOFTWARE (testpc01 has one Persisted value there)."""
    records: list[dict] = []
    for list_name in ("Persisted", "Store"):
        key = _open_key(registry, f"{base_path}\\{list_name}")
        if key is None:
            continue
        key_time = _key_time(key)
        for v in key.values():
            raw = v.raw_data()
            store_time = _filetime_to_iso(raw[0x2C:0x34]) if list_name == "Store" and len(raw) >= 0x34 else None
            records.append(_record(
                "software:compat_assistant_entry", computer_name, user, source_path,
                {"key_path": f"{base_path}\\{list_name}", "list": list_name, "executable_path": v.name(),
                 "store_time_0x2c": store_time, "raw": raw.hex() if list_name == "Store" else None,
                 "key_last_write_time": key_time},
                timestamp=store_time or key_time,
                timestamp_desc="Store Time (0x2C, RegRipper)" if store_time else "Key Last Written",
            ))
    return records


# ---------------------------------------------------------------------------
# Default Browser & File Type Associations
# ---------------------------------------------------------------------------

def _parse_http_handler(registry, hive_label: str, user, computer_name, source_path: str, key_path: str) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    try:
        command = key.value("(default)").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        try:
            command = key.value("").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            return []
    return [_record("software:http_handler", computer_name, user, source_path,
                    {"key_path": key_path, "hive": hive_label, "command": command, "key_last_write_time": _key_time(key)})]


def _parse_start_menu_internet(registry, hive_label: str, user, computer_name, source_path: str, key_path: str) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate StartMenuInternet: %s", exc)
        return []
    records: list[dict] = []
    for sub in subkeys:
        try:
            client_id = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a StartMenuInternet subkey: %s", exc)
            continue
        command = command_time = None
        try:
            cmd_key = sub.subkey("shell").subkey("open").subkey("command")
            command_time = _key_time(cmd_key)
            try:
                command = cmd_key.value("(default)").value()
            except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                command = cmd_key.value("").value()
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            pass
        records.append(_record(
            "software:start_menu_internet_client", computer_name, user, source_path,
            {"key_path": f"{key_path}\\{client_id}", "hive": hive_label, "client_id": client_id, "command": command,
             "command_key_last_write_time": command_time, "key_last_write_time": _key_time(sub)},
        ))
    return records


def _parse_registered_clients(registry, user, computer_name, source_path: str) -> list[dict]:
    """Existence-only listing (client category -> registered client
    names), not a deep recursion into every category's own subtree --
    the browser-specific detail is already covered by
    _parse_start_menu_internet; this is just the broader inventory."""
    key = _open_key(registry, _CLIENTS_PATH)
    if key is None:
        return []
    try:
        category_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Software\\Clients: %s", exc)
        return []
    records: list[dict] = []
    for cat_key in category_subkeys:
        try:
            category = cat_key.name()
            registered = [s.name() for s in cat_key.subkeys()]
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a Clients category: %s", exc)
            continue
        if not registered:
            continue
        records.append(_record(
            "software:registered_client", computer_name, user, source_path,
            {"key_path": f"{_CLIENTS_PATH}\\{category}", "category": category, "registered_clients": registered,
             "key_last_write_time": _key_time(cat_key)},
        ))
    return records


# ---------------------------------------------------------------------------
# MSI Installer Database
# ---------------------------------------------------------------------------

def _parse_msi_products(registry, hive_label: str, user, computer_name, source_path: str, key_path: str) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Installer\\Products: %s", exc)
        return []
    records: list[dict] = []
    for sub in subkeys:
        try:
            compressed = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read an Installer\\Products subkey: %s", exc)
            continue
        product_code = _decompress_msi_guid(compressed)
        # ProductName, and SourceList\\PackageName / LastUsedSource (third
        # ";"-field is the path), as RegRipper msis.pl reads them.
        product_name = _named_values(sub, ["ProductName"])["ProductName"]
        try:
            source_list = _named_values(sub.subkey("SourceList"), ["PackageName", "LastUsedSource"])
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            source_list = {"PackageName": None, "LastUsedSource": None}
        last_used = source_list["LastUsedSource"]
        records.append(_record(
            "software:msi_product", computer_name, user, source_path,
            {"key_path": f"{key_path}\\{compressed}", "hive": hive_label, "compressed_product_code": compressed,
             "product_code": product_code,
             "product_name": product_name, "package_name": source_list["PackageName"],
             "last_used_source": last_used.split(";", 2)[2] if isinstance(last_used, str) and last_used.count(";") >= 2 else last_used,
             "key_last_write_time": _key_time(sub)},
        ))
    return records


def _parse_msi_userdata(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _MSI_USERDATA_PATH)
    if key is None:
        return []
    try:
        sid_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Installer\\UserData: %s", exc)
        return []

    records: list[dict] = []
    for sid_key in sid_subkeys:
        try:
            sid = sid_key.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a UserData SID subkey: %s", exc)
            continue
        try:
            products_key = sid_key.subkey("Products")
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        try:
            product_subkeys = list(products_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate UserData\\%s\\Products: %s", sid, exc)
            continue
        for prod_key in product_subkeys:
            try:
                compressed = prod_key.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a UserData product subkey: %s", exc)
                continue
            try:
                install_props = prod_key.subkey("InstallProperties")
            except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                continue
            data = _named_values(install_props, ["DisplayName", "DisplayVersion", "InstallSource", "InstallDate", "Publisher"])
            install_date = _yyyymmdd_to_iso(data.get("InstallDate"))
            product_path = f"{_MSI_USERDATA_PATH}\\{sid}\\Products\\{compressed}"
            records.append(_record(
                "software:msi_user_install", computer_name, None, source_path,
                {
                    "key_path": product_path, "sid": sid, "compressed_product_code": compressed, "product_code": _decompress_msi_guid(compressed),
                    **data, "install_date_iso": install_date, "key_last_write_time": _key_time(prod_key),
                },
            ))
            records += _install_event("software:msi_user_install", data.get("DisplayName"), install_date,
                                      "Install Date", computer_name, None, source_path, sid=sid, key_path=product_path)
    return records


# ---------------------------------------------------------------------------
# App Paths / ARPCache / OS Version / CBS / SideBySide
# ---------------------------------------------------------------------------

def _parse_app_paths(registry, computer_name, source_path: str, key_path: str = _APP_PATHS_PATH, user=None) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate App Paths: %s", exc)
        return []
    records: list[dict] = []
    for sub in subkeys:
        try:
            exe_name = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read an App Paths subkey: %s", exc)
            continue
        try:
            path = sub.value("(default)").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            try:
                path = sub.value("").value()
            except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                path = None
        try:
            extra_path = sub.value("Path").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            extra_path = None
        records.append(_record(
            "software:app_path", computer_name, user, source_path,
            {"key_path": f"{key_path}\\{exe_name}", "executable_name": exe_name, "path": path,
             "additional_search_path": extra_path,
             "key_last_write_time": _key_time(sub)},
        ))
    return records


def _parse_arp_cache(registry, computer_name, source_path: str, user=None) -> list[dict]:
    key = _open_key(registry, _ARP_CACHE_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate ARPCache: %s", exc)
        return []
    records: list[dict] = []
    for sub in subkeys:
        try:
            app_id = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read an ARPCache subkey: %s", exc)
            continue
        values = _dump_key_values(sub)
        if not values:
            continue
        records.append(_record("software:arpcache_entry", computer_name, user, source_path,
                               {"key_path": f"{_ARP_CACHE_PATH}\\{app_id}", "app_id": app_id, "values": values,
                                "key_last_write_time": _key_time(sub)}))
    return records


def _parse_os_version(registry, computer_name, source_path: str) -> list[dict]:
    """SOFTWARE only -- see module docstring for why the reference's
    NTUSER.DAT claim for this specific entry isn't followed."""
    records: list[dict] = []
    for key_path in _OS_VERSION_PATHS:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        data = _named_values(key, [
            "ProductName", "EditionID", "CompositionEditionID", "CurrentBuild", "CurrentBuildNumber", "UBR",
            "DisplayVersion", "ReleaseId", "CSDVersion", "BuildLab", "BuildLabEx",
            "RegisteredOwner", "RegisteredOrganization", "InstallDate", "InstallTime",
        ])
        if not any(v is not None for v in data.values()):
            continue
        # InstallDate is Unix seconds; InstallTime a FILETIME (RegRipper winver.pl reads both).
        install_date = _unix_epoch_to_iso(data.get("InstallDate"))
        install_time = _filetime_to_iso(data.get("InstallTime"))
        records.append(_record(
            "software:os_version", computer_name, None, source_path,
            {"key_path": key_path, **data, "install_date_iso": install_date, "install_time_iso": install_time,
             "key_last_write_time": _key_time(key)},
        ))
        records += _install_event("software:os_version", data.get("ProductName"), install_time or install_date,
                                  "OS Install Time" if install_time else "OS Install Date", computer_name, None, source_path,
                                  key_path=key_path)
    return records


def _parse_cbs_packages(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _CBS_PACKAGES_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Component Based Servicing\\Packages: %s", exc)
        return []
    records: list[dict] = []
    for sub in subkeys:
        try:
            package_name = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a CBS Packages subkey: %s", exc)
            continue
        data = _named_values(sub, ["CurrentState", "InstallTimeHigh", "InstallTimeLow"])
        install_time = None
        high, low = data.get("InstallTimeHigh"), data.get("InstallTimeLow")
        if isinstance(high, int) and isinstance(low, int):
            install_time = _filetime_to_iso((high << 32) | low)
        records.append(_record(
            "software:cbs_package", computer_name, None, source_path,
            {"key_path": f"{_CBS_PACKAGES_PATH}\\{package_name}", "package_name": package_name,
             "current_state": data.get("CurrentState"), "install_time": install_time, "key_last_write_time": _key_time(sub)},
        ))
        records += _install_event("software:cbs_package", package_name, install_time, "Install Time",
                                  computer_name, None, source_path, key_path=f"{_CBS_PACKAGES_PATH}\\{package_name}")
    return records


def _parse_side_by_side(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _SIDE_BY_SIDE_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    return [_record("software:sidebyside_config", computer_name, None, source_path,
                    {"key_path": _SIDE_BY_SIDE_PATH, "values": values, "key_last_write_time": _key_time(key)})]


# ---------------------------------------------------------------------------
# NTUSER.DAT (per-user)
# ---------------------------------------------------------------------------

def _parse_file_exts(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _FILE_EXTS_PATH)
    if key is None:
        return []
    try:
        ext_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate FileExts: %s", exc)
        return []
    records: list[dict] = []
    for ext_key in ext_subkeys:
        try:
            extension = ext_key.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a FileExts subkey: %s", exc)
            continue
        try:
            user_choice = ext_key.subkey("UserChoice")
            prog_id = user_choice.value("ProgId").value()
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            prog_id = None
        if prog_id is None:
            continue
        records.append(_record(
            "software:file_extension_association", computer_name, user, source_path,
            {"key_path": f"{_FILE_EXTS_PATH}\\{extension}", "extension": extension, "prog_id": prog_id,
             "key_last_write_time": _key_time(ext_key)},
        ))
    return records


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

def _susclient_serial(data) -> Optional[str]:
    """SusClientIdValidation's disk serial number, as susclient.pl's parseSN
    finds it: offset in byte 0, length in byte 2, UTF-16LE."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 3:
        return None
    offset, size = data[0], data[2]
    return data[offset:offset + size].decode("utf-16-le", errors="replace").replace("\x00", "")


def _parse_windows_update_client(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _WINDOWS_UPDATE_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    data = _named_values(key, ["SusClientId", "LastRestorePointSetTime", "SusClientIdValidation"])
    validation = data.pop("SusClientIdValidation")
    data["disk_serial_number"] = _susclient_serial(validation)
    return [_record("software:windows_update_client", computer_name, None, source_path, {
        "key_path": _WINDOWS_UPDATE_PATH, **data, "values": values, "key_last_write_time": _key_time(key),
    })]


def _parse_app_association_toasts(registry, user, computer_name, source_path: str) -> list[dict]:
    """Value names are <ProgId>_<extension or protocol>: the handlers
    Windows offered ("new app can open this") for each file type."""
    key = _open_key(registry, _APP_ASSOC_TOASTS_PATH)
    if key is None:
        return []
    associations = []
    for v in _dump_key_values(key):
        prog_id, _, association = str(v["name"]).rpartition("_")
        associations.append({"name": v["name"], "prog_id": prog_id or None, "association": association,
                             "value": v["value"]})
    if not associations:
        return []
    return [_record("software:application_association_toasts", computer_name, user, source_path, {
        "key_path": _APP_ASSOC_TOASTS_PATH, "associations": associations, "key_last_write_time": _key_time(key),
    })]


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
    records += _parse_installed_programs(registry, None, computer_name, source_path, hkcu=False)
    records += _parse_appcompat_custom(registry, computer_name, source_path)
    records += _parse_appcompat_installedsdb(registry, computer_name, source_path)
    records += _parse_appcompat_layers(registry, None, computer_name, source_path, _APPCOMPAT_LAYERS_PATHS)
    records += _parse_compat_assistant(registry, None, computer_name, source_path, _COMPAT_ASSISTANT_PATH)
    records += _parse_http_handler(registry, "HKLM", None, computer_name, source_path, _HTTP_HANDLER_PATH)
    records += _parse_start_menu_internet(registry, "HKLM", None, computer_name, source_path, _START_MENU_INTERNET_PATH)
    records += _parse_registered_clients(registry, None, computer_name, source_path)
    records += _parse_msi_products(registry, "HKLM", None, computer_name, source_path, _MSI_PRODUCTS_PATH)
    records += _parse_msi_userdata(registry, computer_name, source_path)
    records += _parse_app_paths(registry, computer_name, source_path)
    records += _parse_os_version(registry, computer_name, source_path)
    records += _parse_cbs_packages(registry, computer_name, source_path)
    records += _parse_side_by_side(registry, computer_name, source_path)
    records += _parse_windows_update_client(registry, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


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
    records += _parse_installed_programs(registry, user, computer_name, source_path, hkcu=True)
    records += _parse_appcompat_layers(registry, user, computer_name, source_path, [_APPCOMPAT_LAYERS_PATH_HKCU])
    records += _parse_compat_assistant(registry, user, computer_name, source_path)
    records += _parse_app_paths(registry, computer_name, source_path, _APP_PATHS_PATH_HKCU, user=user)
    records += _parse_arp_cache(registry, computer_name, source_path, user=user)
    records += _parse_http_handler(registry, "HKCU", user, computer_name, source_path, _HTTP_HANDLER_PATH_HKCU)
    records += _parse_start_menu_internet(registry, "HKCU", user, computer_name, source_path, _START_MENU_INTERNET_PATH_HKCU)
    records += _parse_registered_clients(registry, user, computer_name, source_path)
    records += _parse_msi_products(registry, "HKCU", user, computer_name, source_path, _MSI_PRODUCTS_PATH_HKCU)
    records += _parse_file_exts(registry, user, computer_name, source_path)
    records += _parse_app_association_toasts(registry, user, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def run(
    software_hive_path: Optional[Path], user_profiles: Optional[dict] = None, computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """
    Entry point matching this project's other parsers' run() signature,
    but -- like autostart_parser.py/network_parser.py -- takes the
    whole user_profiles dict since the per-user artifacts need running
    once per user, not once per file.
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
    parser = argparse.ArgumentParser(description="Extract software installation/execution registry entries (Uninstall, AppCompat, MSI, App Paths, ...).")
    parser.add_argument("--software-hive", type=Path, default=None)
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
