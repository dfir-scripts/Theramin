#!/usr/bin/env python3
r"""
applications_parser.py
=========================
Extracts the "applications_and_communications" registry entries from
this project's bundled registry artifact reference (theramin_core/core/
reference/windows_registry_artifacts_schema_v0.3.json) -- used as a
coverage checklist, not an extraction spec, same discipline as every
other category pass so far. No overlap with any existing parser was
found. All 8 entries are per-user (NTUSER.DAT).

VERIFICATION -- Office TrustRecords: the reference calls this "the
highest-value Office artifact" but doesn't even list its real key path
among its own cited keys, and the byte layout is genuinely easy to get
wrong (no binary structure is decoded before it is checked against a
reference). Independently verified before writing the decoder,
not assumed from general recollection of "trust records store a
timestamp":
  Key: Software\Microsoft\Office\{version}\{AppName}\Security\
       Trusted Documents\TrustRecords
  Value name: the trusted document's full path.
  Value data: 24-byte REG_BINARY --
    bytes[0:8]   FILETIME (when trust was granted)
    bytes[8:20]  unrecognized/unverified -- reported as raw hex, not
                 asserted (see below)
    bytes[20:24] flag: 01 00 00 00 = editing enabled only;
                        FF FF FF 7F = macros enabled
  The middle 12 bytes' meaning was NOT found documented with usable
  confidence anywhere checked -- reported as raw hex rather than
  guessed at, same "detect, don't overclaim structure" posture as
  everywhere else in this project.

The reference's own key list for Office is unusually imprecise even by
this project's already-established pattern of catching such things --
one entry is a literal, non-existent path (Software\Microsoft\Office\
*\*), used here as an intentional signal to enumerate real version/app
subkeys generically rather than hardcode a fixed app list (Word/Excel/
PowerPoint/... would silently miss any app not on that list; a real
Windows install can have as few as 2 or as many as a dozen).

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here. Office File/Place MRU entries are reported
with their leading "[F...][T...]" bracket-metadata prefix left intact
in the raw string, alongside a best-effort trailing-path extraction --
the bracket prefix's own internal encoding (it embeds a hex FILETIME)
was NOT independently verified, so it is not decoded, only the
trailing path portion after the last "]" is split out.

The genuinely obscure "Office test\Special\Perf" key IS included
despite the odd name -- it's a real, well-documented Office-loads-a-
DLL-at-startup persistence technique (used by real APT groups, not a
theoretical curiosity), and is trivially simple to extract (a single
default value).

Outlook folder home pages (WebView\\<folder>\\URL) and every Outlook\\Security
value, per Office version (outlook_homepage.pl).

Several entries (Outlook profiles, Speech Recognition) are extracted
via a generic verbatim dump -- neither has a confidently-documented
value-name-level structure across the wide range of Outlook/Windows
versions this project might see.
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

log = logging.getLogger("applications_parser")
SOURCE_TOOL = "applications_parser.py"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

_OFFICE_ROOT_PATH = r"Software\Microsoft\Office"
_OFFICE_USER_INFO_PATH = r"Software\Microsoft\Office\Common\UserInfo"
_OFFICE_TEST_PERF_PATH = r"Software\Microsoft\Office test\Special\Perf"
_OUTLOOK_PROFILES_PATH = r"Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles"
_MEDIA_PLAYER_RECENT_PATH = r"Software\Microsoft\MediaPlayer\Player\RecentFileList"
_MEDIA_PLAYER_PREFS_PATH = r"Software\Microsoft\MediaPlayer\Preferences"
_MMC_RECENT_PATH = r"Software\Microsoft\Microsoft Management Console\Recent File List"
# RegRipper applets.pl
_PAINT_RECENT_PATH = r"Software\Microsoft\Windows\CurrentVersion\Applets\Paint\Recent File List"
_REGEDIT_PATH = r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit"
_OE_IDENTITIES_PATH = "Identities"  # Outlook Express / Windows Mail identities (RegRipper identities.pl)
_SNAPSHOT_VIEWER_RECENT_PATH = r"Software\Microsoft\Snapshot Viewer\Recent File List"
_SPEECH_PATH = r"Software\Microsoft\Speech"
_UNREAD_MAIL_PATH = r"Software\Microsoft\Windows\CurrentVersion\UnreadMail"
_DEPENDENCY_WALKER_RECENT_PATH = r"Software\Microsoft\Dependency Walker\Recent File List"

# Verified against real, documented behavior -- see module docstring.
_TRUST_FLAGS = {b"\x01\x00\x00\x00": "editing_enabled", b"\xff\xff\xff\x7f": "macros_enabled"}

_OFFICE_VERSION_RE = re.compile(r"^\d{1,2}\.0$")
_MRU_BRACKET_PREFIX_RE = re.compile(r"^(?:\[[^\]]*\])+")
# "[F00000000][T01D6FEDB46A68760][O00000000]*C:\path": T is a FILETIME in hex,
# high word first (RegRipper msoffice.pl processMRUValue/getFileTimeStr).
_MRU_TIME_RE = re.compile(r"\[T([0-9A-Fa-f]{16})\]")

# Office settings RegRipper's msoffice.pl reports, per key under Office\<version>.
_OFFICE_SETTINGS = {
    "Common": ("AdditionalActionsDLL",),
    r"Common\Internet": ("UseRWHlinkNavigation",),
    "Options": ("DontUpdateLinks",),
    "Security": ("VBAWarnings", "blockcontentexecutionfrominternet", "AccessVBOM", "PackagerPrompt"),
}
_VBA_WARNINGS = {1: "Enable all macros", 2: "Disable all macros w/ notification",
                 3: "Disable all macros except digitally signed macros", 4: "Disable all macros w/o notification"}
_SPEECH_VALUES = (
    (r"CurrentUserLexicon\{C9E37C15-DF92-4727-85D6-72E5EEB6995A}\Files", "Datafile", "current_user_lexicon_datafile"),
    ("Voices", "DefaultTokenId", "voices_default_token_id"),
    ("PhoneConverters", "DefaultTokenId", "phone_converters_default_token_id"),
)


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


def _safe_timestamp(key) -> Optional[str]:
    """Key LastWriteTime -- same convention as services_parser.py/
    execution_artifacts_parser.py/user_activity_parser.py: no more
    specific per-value timestamp exists for most of these artifacts, so
    the key's own LastWrite is the closest real timestamp available."""
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read timestamp for %s: %s", key.path(), exc)
        return None


# Things the user did; the rest is configuration (docs/REFERENCE.md, "A record's shape").
_EVENT_TYPES = {
    "applications:office_trust_record", "applications:office_mru", "applications:word_reading_location",
    "applications:media_player_recent_file", "applications:mmc_recent_console",
    "applications:snapshot_viewer_recent_file", "applications:dependency_walker_recent_file",
    "applications:paint_recent_file", "applications:regedit_last_key", "applications:office_server_cache",
    "applications:office_identity_login",
}


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict, timestamp=None,
            timestamp_desc: Optional[str] = None) -> dict:
    """A config record without a timestamp is timed by its key's last write;
    a timestamp passed without timestamp_desc is a key's last write."""
    is_event = artifact_type in _EVENT_TYPES
    if timestamp is None and not is_event and data.get("key_last_write_time"):
        timestamp = data["key_last_write_time"]
    if timestamp and not timestamp_desc:
        timestamp_desc = "Key Last Written"
    return {
        "timestamp": timestamp,
        "timestamp_desc": timestamp_desc if timestamp else None,
        "kind": "event" if is_event else "config",
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": user,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


def _parse_recent_file_list(registry, key_path: str, artifact_type: str, user, computer_name, source_path: str) -> list[dict]:
    """Shared 'flat MRU dump' shape used by MMC, Snapshot Viewer,
    Dependency Walker, and Media Player's RecentFileList -- all four
    are the identical Filen/ItemN = path value convention."""
    key = _open_key(registry, key_path)
    if key is None:
        return []
    timestamp = _safe_timestamp(key)
    entries = [v for v in _dump_key_values(key) if v["name"] != "MRUListEx"]
    # MFC recent file lists (File1, File2, ...): the lowest number is the most
    # recent, and only it is dated by the key's last write.
    numbers = [int(m.group(1)) for m in (re.search(r"(\d+)$", v["name"]) for v in entries) if m]
    newest = min(numbers) if numbers else None
    records = []
    for v in entries:
        m = re.search(r"(\d+)$", v["name"])
        number = int(m.group(1)) if m else None
        records.append(_record(
            artifact_type, computer_name, user, source_path,
            {"entry_name": v["name"], "path": v["value"], "key_path": key_path, "key_last_write_time": timestamp},
            timestamp=timestamp if number is not None and number == newest else None,
        ))
    return sorted(records, key=lambda r: int(re.search(r"(\d+)$", r["data"]["entry_name"]).group(1))
                  if re.search(r"(\d+)$", r["data"]["entry_name"]) else 1 << 30)


# ---------------------------------------------------------------------------
# Microsoft Office
# ---------------------------------------------------------------------------

def _office_version_subkeys(office_key) -> list:
    try:
        subkeys = list(office_key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Office version subkeys: %s", exc)
        return []
    return [s for s in subkeys if _OFFICE_VERSION_RE.match(_safe_name(s) or "")]


def _safe_name(key) -> Optional[str]:
    try:
        return key.name()
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read a registry key's name: %s", exc)
        return None


def _parse_office_trust_records(registry, user, computer_name, source_path: str) -> list[dict]:
    office_key = _open_key(registry, _OFFICE_ROOT_PATH)
    if office_key is None:
        return []
    records: list[dict] = []
    for version_key in _office_version_subkeys(office_key):
        version = _safe_name(version_key)
        try:
            app_subkeys = list(version_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate apps under Office\\%s: %s", version, exc)
            continue
        for app_key in app_subkeys:
            app_name = _safe_name(app_key)
            if app_name is None:
                continue
            try:
                trust_key = app_key.subkey("Security").subkey("Trusted Documents").subkey("TrustRecords")
            except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                continue
            for v in _dump_key_values(trust_key):
                raw = v["value"]
                if not isinstance(raw, bytes) or len(raw) < 24:
                    continue
                trust_time = _filetime_to_iso(raw[0:8])
                # RegRipper msoffice.pl reads the flag from the last 4 bytes
                flag_bytes = raw[-4:]
                records.append(_record(
                    "applications:office_trust_record", computer_name, user, source_path,
                    {
                        "key_path": f"{_OFFICE_ROOT_PATH}\\{version}\\{app_name}\\Security\\Trusted Documents\\TrustRecords",
                        "office_version": version, "application": app_name, "document_path": v["name"],
                        "trusted_time": trust_time, "trust_flag": _TRUST_FLAGS.get(bytes(flag_bytes)),
                        "trust_flag_hex": flag_bytes.hex(), "unknown_bytes_hex": raw[8:-4].hex(),
                        "key_last_write_time": _safe_timestamp(trust_key),
                    },
                    timestamp=trust_time, timestamp_desc="Document Trusted",
                ))
    return records


def _mru_lists(app_key):
    """(account, MRU type, key) for File MRU / Place MRU directly under the
    application and under each User MRU\\<account> (Office 2016+/365)."""
    for mru_label in ("File MRU", "Place MRU"):
        try:
            yield None, mru_label, app_key.subkey(mru_label)
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            pass
    try:
        accounts = list(app_key.subkey("User MRU").subkeys())
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
        return
    for account_key in accounts:
        for mru_label in ("File MRU", "Place MRU"):
            try:
                yield _safe_name(account_key), mru_label, account_key.subkey(mru_label)
            except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                pass


def _parse_office_mru_value(raw: str) -> tuple[Optional[str], Optional[str]]:
    """(path, time) from an "Item N" value."""
    match = _MRU_TIME_RE.search(raw)
    when = None
    if match:
        hex_str = match.group(1)
        when = _filetime_to_iso(int(hex_str, 16))
    path = raw.split("*", 1)[1] if "*" in raw else _MRU_BRACKET_PREFIX_RE.sub("", raw)
    return path or None, when


def _parse_office_mru(registry, user, computer_name, source_path: str) -> list[dict]:
    office_key = _open_key(registry, _OFFICE_ROOT_PATH)
    if office_key is None:
        return []
    records: list[dict] = []
    for version_key in _office_version_subkeys(office_key):
        version = _safe_name(version_key)
        try:
            app_subkeys = list(version_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate apps under Office\\%s: %s", version, exc)
            continue
        for app_key in app_subkeys:
            app_name = _safe_name(app_key)
            if app_name is None:
                continue
            for account, mru_label, mru_key in _mru_lists(app_key):
                key_time = _safe_timestamp(mru_key)
                for v in _dump_key_values(mru_key):
                    if not isinstance(v["value"], str):
                        continue
                    # "Item N" are the recent entries; other names (FOLDERID_Desktop, ...)
                    # are pinned locations, kept undated.
                    is_item = v["name"].startswith("Item")
                    path, when = _parse_office_mru_value(v["value"]) if is_item else (v["value"], None)
                    records.append(_record(
                        "applications:office_mru", computer_name, user, source_path,
                        {
                            "key_path": f"{_OFFICE_ROOT_PATH}\\{version}\\{app_name}\\" + (f"User MRU\\{account}\\" if account else "") + mru_label,
                            "office_version": version, "application": app_name, "mru_type": mru_label,
                            "account": account, "entry_name": v["name"], "is_mru_item": is_item,
                            "raw_value": v["value"], "path": path, "last_opened": when,
                            "key_last_write_time": key_time,
                        },
                        timestamp=when, timestamp_desc="Last Opened" if when else None,
                    ))
    return records


def _parse_office_identities(registry, user, computer_name, source_path: str) -> list[dict]:
    office_key = _open_key(registry, _OFFICE_ROOT_PATH)
    if office_key is None:
        return []
    records: list[dict] = []
    for version_key in _office_version_subkeys(office_key):
        version = _safe_name(version_key)
        try:
            identities = list(version_key.subkey("Common").subkey("Identity").subkey("Identities").subkeys())
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        for identity in identities:
            values = {v["name"]: v["value"] for v in _dump_key_values(identity)}
            identity_path = f"{_OFFICE_ROOT_PATH}\\{version}\\Common\\Identity\\Identities\\{_safe_name(identity)}"
            records.append(_record("applications:office_identity", computer_name, user, source_path, {
                "key_path": identity_path, "office_version": version, "identity": _safe_name(identity),
                "friendly_name": values.get("FriendlyName"), "email_address": values.get("EmailAddress"),
                "provider_id": values.get("ProviderId"), "values": [
                    {"name": k, "value": v} for k, v in values.items()
                    if k not in ("FriendlyName", "EmailAddress", "ProviderId")],
                "key_last_write_time": _safe_timestamp(identity),
            }))
            # AuthHistory\LastLoginTime: a FILETIME, REG_QWORD on real hives (msoffice_tln.pl).
            try:
                auth = identity.subkey("AuthHistory")
                raw = auth.value("LastLoginTime").value()
            except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                continue
            last_login = _filetime_to_iso(raw)
            if last_login:
                records.append(_record("applications:office_identity_login", computer_name, user, source_path, {
                    "key_path": f"{identity_path}\\AuthHistory", "office_version": version, "identity": _safe_name(identity),
                    "signin_name": values.get("SigninName"), "email_address": values.get("EmailAddress"),
                    "last_login_time": last_login, "key_last_write_time": _safe_timestamp(auth),
                }, timestamp=last_login, timestamp_desc="Last Login"))
    return records


def _parse_office_settings(registry, user, computer_name, source_path: str) -> list[dict]:
    """Macro/OLE/link security settings (msoffice.pl), per Office version and
    application; one record per key that holds any of them."""
    office_key = _open_key(registry, _OFFICE_ROOT_PATH)
    if office_key is None:
        return []
    records: list[dict] = []
    for version_key in _office_version_subkeys(office_key):
        version = _safe_name(version_key)
        try:
            scopes = [(None, version_key)] + [(_safe_name(a), a) for a in version_key.subkeys()]
        except Exception:  # noqa: BLE001
            continue
        for app_name, scope_key in scopes:
            for sub_path, names in _OFFICE_SETTINGS.items():
                if (app_name is None) != sub_path.startswith("Common"):
                    continue
                try:
                    key = scope_key
                    for part in sub_path.split("\\"):
                        key = key.subkey(part)
                except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                    continue
                found = {}
                for name in names:
                    try:
                        found[name] = key.value(name).value()
                    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                        pass
                if not found:
                    continue
                scope_path = f"{_OFFICE_ROOT_PATH}\\{version}\\{app_name}" if app_name else f"{_OFFICE_ROOT_PATH}\\{version}"
                data = {"key_path": f"{scope_path}\\{sub_path}", "office_version": version, "application": app_name,
                        "key": sub_path,
                        "settings": found, "key_last_write_time": _safe_timestamp(key)}
                if "VBAWarnings" in found:
                    try:
                        data["vba_warnings_meaning"] = _VBA_WARNINGS.get(int(found["VBAWarnings"]))
                    except (TypeError, ValueError):
                        data["vba_warnings_meaning"] = None
                records.append(_record("applications:office_setting", computer_name, user, source_path, data))
    return records


def _parse_outlook_homepage(registry, user, computer_name, source_path: str) -> list[dict]:
    """Outlook\\WebView\\<folder> (a folder home page URL, the Outlook
    home-page attack) and every Outlook\\Security value
    (EnableRoamingFolderHomepages, NonDefaultStoreScript,
    EnableUnsafeClientMailRules, ...), as outlook_homepage.pl reads them
    for Office 9.0-17.0. outlook_homepage.pl reads WebView\\Inbox only."""
    office_key = _open_key(registry, _OFFICE_ROOT_PATH)
    if office_key is None:
        return []
    records: list[dict] = []
    for version_key in _office_version_subkeys(office_key):
        version = _safe_name(version_key)
        try:
            outlook = version_key.subkey("Outlook")
        except Registry.RegistryKeyNotFoundException:
            continue
        try:
            folders = list(outlook.subkey("WebView").subkeys())
        except Registry.RegistryKeyNotFoundException:
            folders = []
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate Outlook WebView under Office\\%s: %s", version, exc)
            folders = []
        for folder in folders:
            values = {v["name"]: v["value"] for v in _dump_key_values(folder)}
            records.append(_record("applications:outlook_webview", computer_name, user, source_path, {
                "key_path": f"{_OFFICE_ROOT_PATH}\\{version}\\Outlook\\WebView\\{_safe_name(folder)}",
                "office_version": version, "folder": _safe_name(folder), "URL": values.get("URL"),
                "values": values, "key_last_write_time": _safe_timestamp(folder),
            }))
        try:
            security = outlook.subkey("Security")
        except Registry.RegistryKeyNotFoundException:
            continue
        records.append(_record("applications:outlook_security", computer_name, user, source_path, {
            "key_path": f"{_OFFICE_ROOT_PATH}\\{version}\\Outlook\\Security",
            "office_version": version, "values": {v["name"]: v["value"] for v in _dump_key_values(security)},
            "key_last_write_time": _safe_timestamp(security),
        }))
    return records


def _parse_word_reading_locations(registry, user, computer_name, source_path: str) -> list[dict]:
    office_key = _open_key(registry, _OFFICE_ROOT_PATH)
    if office_key is None:
        return []
    records: list[dict] = []
    for version_key in _office_version_subkeys(office_key):
        version = _safe_name(version_key)
        try:
            documents = list(version_key.subkey("Word").subkey("Reading Locations").subkeys())
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        for doc in documents:
            values = {v["name"]: v["value"] for v in _dump_key_values(doc)}
            key_time = _safe_timestamp(doc)
            # Datetime has no zone (e.g. "2021-01-07T23:51"), so it stays in data
            records.append(_record("applications:word_reading_location", computer_name, user, source_path, {
                "key_path": f"{_OFFICE_ROOT_PATH}\\{version}\\Word\\Reading Locations\\{_safe_name(doc)}",
                "office_version": version, "entry": _safe_name(doc), "file_path": values.get("File Path"),
                "datetime_no_zone": values.get("Datetime"), "position": values.get("Position"),
                "key_last_write_time": key_time,
            }, timestamp=key_time))
    return records


def _parse_office_user_info(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _OFFICE_USER_INFO_PATH)
    if key is None:
        return []
    data: dict = {}
    for name in ("UserName", "Company", "UserInitials"):
        try:
            data[name] = key.value(name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            data[name] = None
    if not any(data.values()):
        return []
    timestamp = _safe_timestamp(key)
    data["key_path"] = _OFFICE_USER_INFO_PATH
    data["key_last_write_time"] = timestamp
    return [_record("applications:office_user_info", computer_name, user, source_path, data, timestamp=timestamp)]


def _parse_office_addins(registry, user, computer_name, source_path: str) -> list[dict]:
    office_key = _open_key(registry, _OFFICE_ROOT_PATH)
    if office_key is None:
        return []
    records: list[dict] = []
    for version_key in _office_version_subkeys(office_key):
        version = _safe_name(version_key)
        try:
            app_subkeys = list(version_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate apps under Office\\%s: %s", version, exc)
            continue
        for app_key in app_subkeys:
            app_name = _safe_name(app_key)
            if app_name is None:
                continue
            try:
                addins_key = app_key.subkey("Addins")
            except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                continue
            try:
                addin_subkeys = list(addins_key.subkeys())
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not enumerate Addins under %s\\%s: %s", version, app_name, exc)
                continue
            for addin_key in addin_subkeys:
                addin_id = _safe_name(addin_key)
                if addin_id is None:
                    continue
                try:
                    load_behavior = addin_key.value("LoadBehavior").value()
                except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                    load_behavior = None
                timestamp = _safe_timestamp(addin_key)
                records.append(_record(
                    "applications:office_addin", computer_name, user, source_path,
                    {"key_path": f"{_OFFICE_ROOT_PATH}\\{version}\\{app_name}\\Addins\\{addin_id}", "office_version": version,
                     "application": app_name, "addin_id": addin_id, "load_behavior": load_behavior,
                     "key_last_write_time": timestamp},
                    timestamp=timestamp,
                ))
    return records


def _parse_office_test_persistence(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _OFFICE_TEST_PERF_PATH)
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
    return [_record("applications:office_test_perf_persistence", computer_name, user, source_path, {"key_path": _OFFICE_TEST_PERF_PATH, "dll_path": dll_path, "key_last_write_time": timestamp},
                    timestamp=timestamp)]


# ---------------------------------------------------------------------------
# Outlook / Media Player / MMC / Snapshot Viewer / Speech / Mail / Dep Walker
# ---------------------------------------------------------------------------

def _parse_outlook_profiles(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _OUTLOOK_PROFILES_PATH)
    if key is None:
        return []
    try:
        profile_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Outlook Profiles: %s", exc)
        return []
    records: list[dict] = []
    for profile_key in profile_subkeys:
        profile_name = _safe_name(profile_key)
        if profile_name is None:
            continue
        try:
            account_subkeys = [s.name() for s in profile_key.subkeys()]
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate accounts under profile %s: %s", profile_name, exc)
            account_subkeys = []
        timestamp = _safe_timestamp(profile_key)
        records.append(_record(
            "applications:outlook_profile", computer_name, user, source_path,
            {"key_path": f"{_OUTLOOK_PROFILES_PATH}\\{profile_name}", "profile_name": profile_name,
             "values": _dump_key_values(profile_key), "account_ids": account_subkeys,
             "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    return records


def _parse_regedit_last_key(registry, user, computer_name, source_path: str) -> list[dict]:
    """Regedit's LastKey, written when Regedit closes; dated by the key's
    last write (applets.pl; RECmd "Regedit.exe Last Run")."""
    key = _open_key(registry, _REGEDIT_PATH)
    if key is None:
        return []
    try:
        last_key = key.value("LastKey").value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return []
    timestamp = _safe_timestamp(key)
    return [_record("applications:regedit_last_key", computer_name, user, source_path,
                    {"LastKey": last_key, "key_path": _REGEDIT_PATH, "key_last_write_time": timestamp},
                    timestamp=timestamp)]


def _parse_oe_identities(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _OE_IDENTITIES_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    return [_record("applications:outlook_express_identities", computer_name, user, source_path, {
        "key_path": _OE_IDENTITIES_PATH, "values": values, "key_last_write_time": _safe_timestamp(key),
    })]


def _parse_office_server_cache(registry, user, computer_name, source_path: str) -> list[dict]:
    """Office\\<version>\\Common\\Internet\\Server Cache\\<server>: one per server
    Office connected to, dated by its key's last write; Expiration is a
    FILETIME (oisc.pl, which reads only the newest version; RECmd's
    "Connections Made By MS Office" reads all)."""
    office_key = _open_key(registry, _OFFICE_ROOT_PATH)
    if office_key is None:
        return []
    records = []
    for version_key in _office_version_subkeys(office_key):
        version = _safe_name(version_key)
        key_path = f"{_OFFICE_ROOT_PATH}\\{version}\\Common\\Internet\\Server Cache"
        cache = _open_key(registry, key_path)
        if cache is None:
            continue
        for server in cache.subkeys():
            values = {v["name"]: v["value"] for v in _dump_key_values(server)}
            timestamp = _safe_timestamp(server)
            records.append(_record("applications:office_server_cache", computer_name, user, source_path, {
                "office_version": version, "server": server.name(), "WebURL": values.get("WebURL"),
                "expiration": _filetime_to_iso(values.get("Expiration")), "values": values,
                "key_path": f"{key_path}\\{server.name()}", "key_last_write_time": timestamp,
            }, timestamp=timestamp))
    return records


def _parse_speech_recognition(registry, user, computer_name, source_path: str) -> list[dict]:
    """The values RegRipper speech.pl reports; the subkey names are kept too."""
    key = _open_key(registry, _SPEECH_PATH)
    if key is None:
        return []
    data: dict = {"key_path": _SPEECH_PATH}
    for sub_path, value_name, field in _SPEECH_VALUES:
        try:
            sub = key
            for part in sub_path.split("\\"):
                sub = sub.subkey(part)
            data[field] = sub.value(value_name).value()
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            data[field] = None
    try:
        data["subkey_names"] = [s.name() for s in key.subkeys()]
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Speech subkeys: %s", exc)
        data["subkey_names"] = []
    data["values"] = _dump_key_values(key)
    if not data["values"] and not data["subkey_names"]:
        return []
    data["key_last_write_time"] = _safe_timestamp(key)
    return [_record("applications:speech_recognition_config", computer_name, user, source_path, data)]


def _parse_unread_mail(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _UNREAD_MAIL_PATH)
    if key is None:
        return []
    try:
        account_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate UnreadMail accounts: %s", exc)
        return []
    records: list[dict] = []
    for sub in account_subkeys:
        account_id = _safe_name(sub)
        if account_id is None:
            continue
        try:
            message_count = sub.value("MessageCount").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            message_count = None
        timestamp = _safe_timestamp(sub)
        records.append(_record("applications:unread_mail_account", computer_name, user, source_path, {"key_path": f"{_UNREAD_MAIL_PATH}\\{account_id}", "account_id": account_id, "message_count": message_count,
                                       "key_last_write_time": timestamp}, timestamp=timestamp))
    return records


def _parse_media_player_preferences(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _MEDIA_PLAYER_PREFS_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    timestamp = _safe_timestamp(key)
    return [_record("applications:media_player_preferences", computer_name, user, source_path, {"key_path": _MEDIA_PLAYER_PREFS_PATH, "values": values, "key_last_write_time": timestamp},
                    timestamp=timestamp)]


def run(
    ntuser_hive_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature.
    Never raises -- a missing/corrupted NTUSER.DAT returns ([], stats)
    with stats['ok'] = False."""
    stats: dict = {"ok": False}
    registry = _open_hive(ntuser_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(ntuser_hive_path), str(ntuser_hive_path))
    records: list[dict] = []
    records += _parse_office_trust_records(registry, user, computer_name, source_path)
    records += _parse_office_mru(registry, user, computer_name, source_path)
    records += _parse_office_identities(registry, user, computer_name, source_path)
    records += _parse_office_settings(registry, user, computer_name, source_path)
    records += _parse_word_reading_locations(registry, user, computer_name, source_path)
    records += _parse_office_user_info(registry, user, computer_name, source_path)
    records += _parse_office_addins(registry, user, computer_name, source_path)
    records += _parse_office_test_persistence(registry, user, computer_name, source_path)
    records += _parse_outlook_profiles(registry, user, computer_name, source_path)
    records += _parse_recent_file_list(registry, _MEDIA_PLAYER_RECENT_PATH, "applications:media_player_recent_file", user, computer_name, source_path)
    records += _parse_media_player_preferences(registry, user, computer_name, source_path)
    records += _parse_recent_file_list(registry, _MMC_RECENT_PATH, "applications:mmc_recent_console", user, computer_name, source_path)
    records += _parse_recent_file_list(registry, _SNAPSHOT_VIEWER_RECENT_PATH, "applications:snapshot_viewer_recent_file", user, computer_name, source_path)
    records += _parse_speech_recognition(registry, user, computer_name, source_path)
    records += _parse_unread_mail(registry, user, computer_name, source_path)
    records += _parse_recent_file_list(registry, _DEPENDENCY_WALKER_RECENT_PATH, "applications:dependency_walker_recent_file", user, computer_name, source_path)
    records += _parse_recent_file_list(registry, _PAINT_RECENT_PATH, "applications:paint_recent_file", user, computer_name, source_path)
    records += _parse_regedit_last_key(registry, user, computer_name, source_path)
    records += _parse_oe_identities(registry, user, computer_name, source_path)
    records += _parse_office_server_cache(registry, user, computer_name, source_path)
    records += _parse_outlook_homepage(registry, user, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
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
    parser = argparse.ArgumentParser(description="Extract application/communications registry entries (Office, Outlook, Media Player, MMC, ...).")
    parser.add_argument("ntuser_hive", type=Path, nargs="?", default=None)
    parser.add_argument("--users-dir", type=Path, default=None,
                        help="Users folder: reads <user>/NTUSER.DAT for every profile")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("--user", default=None)
    args = parser.parse_args()

    if args.ntuser_hive is None and args.users_dir is None:
        parser.error("give an NTUSER.DAT or --users-dir")

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    hives = [(args.ntuser_hive, args.user)] if args.ntuser_hive else []
    if args.users_dir:
        for profile in sorted(p for p in args.users_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            hive = next((f for f in profile.iterdir() if f.name.lower() == "ntuser.dat" and f.is_file()), None)
            if hive is not None:
                hives.append((hive, profile.name))
    records, failed = [], []
    for hive, user in hives:
        hive_records, hive_stats = run(hive, computer_name=args.comp_name, user=user)
        records.extend(hive_records)
        if not hive_stats["ok"]:
            failed.append(str(hive))
    stats = {"ok": bool(hives) and len(failed) < len(hives)}

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = [f"NTUSER.DAT could not be parsed: {h}" for h in failed]
    if not hives:
        problems.append("no NTUSER.DAT found")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
