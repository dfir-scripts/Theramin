#!/usr/bin/env python3
r"""
usrclass_parser.py
====================
Extracts per-user UsrClass.dat (HKCU\Software\Classes) artifacts, covering
RegRipper's usrclass plugins other than shellbags (shellbags_parser.py):

  muicache      Local Settings\Software\Microsoft\Windows\Shell\MUICache
                (and the XP-era Software\Microsoft\Windows\ShellNoRoam\MUICache,
                which is in NTUSER.DAT: run_ntuser, and --users-dir reads both):
                one record per program, FriendlyAppName/ApplicationCompany joined.
  clsid         CLSID and Wow6432Node\CLSID: LocalServer32, InprocServer32,
                ProgID, TreatAs, ScriptletURL defaults with their key times.
  shell_command <class>\shell\open\command for the classes uacbypass.pl
                checks (exefile, Folder, mscfile, ms-settings, the Settings
                AppX class, Launcher.SystemSettings) and cmd_shell.pl
                (cmdfile, batfile, csfile, htafile, piffile), with DelegateExecute,
                and exefile\shell\runas\command with IsolatedCommand.
  exefile_assoc root classes whose default value is "exefile" (exefile.pl).
  appx_debug    ActivatableClasses\Package\*\DebugInformation\*\DebugPath
                (appx.pl).
  photos_item   Photos app PersistedStorageItemTable\ManagedByApp entries:
                FilePath, Flags, LastUpdatedTime (photos.pl).

With --software-hive, the machine-wide classes in SOFTWARE\Classes
(HKLM\Software\Classes) get the clsid, shell_command and exefile_assoc
passes too, as classes:* records with no user (clsid.pl and exefile.pl on
SOFTWARE, plus Wow6432Node; uacbypass.pl and scriptleturl.pl's "Classes\"
paths).

Key paths and value names follow RegRipper's plugins (muicache.pl, clsid.pl,
uacbypass.pl, exefile.pl, appx.pl, photos.pl, scriptleturl.pl).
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

from Registry import Registry

log = logging.getLogger("usrclass_parser")

SOURCE_TOOL = "usrclass_parser.py"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

_MUICACHE_PATHS = (r"Local Settings\Software\Microsoft\Windows\Shell\MUICache",)
_NTUSER_MUICACHE_PATHS = (r"Software\Microsoft\Windows\ShellNoRoam\MUICache",)
_MUICACHE_SUFFIXES = {"FriendlyAppName": "friendly_app_name", "ApplicationCompany": "application_company"}
_CLSID_PATHS = ("CLSID", r"Wow6432Node\CLSID")
_CLSID_SUBKEYS = ("LocalServer32", "InprocServer32", "ProgID", "TreatAs", "ScriptletURL")
_SHELL_OPEN_CLASSES = (
    "exefile", "Folder", "mscfile", "ms-settings",
    "AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2", "Launcher.SystemSettings",
    "cmdfile", "batfile", "csfile", "htafile", "piffile",  # cmd_shell.pl
)
_APPX_PACKAGE_PATH = r"ActivatableClasses\Package"
_PHOTOS_PATH = (
    r"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData"
    r"\microsoft.windowsphotos_8wekyb3d8bbwe\PersistedStorageItemTable\ManagedByApp"
)
_USRCLASS_RELATIVE = ("AppData", "Local", "Microsoft", "Windows", "UsrClass.dat")


def _iso(dt: datetime) -> Optional[str]:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt.year > 1601 else None


def _filetime_to_iso(raw) -> Optional[str]:
    """FILETIME as 8 raw bytes, a REG_QWORD int, or the datetime
    python-registry makes of a REG_FILETIME."""
    if isinstance(raw, datetime):
        return _iso(raw)
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, (bytes, bytearray)) and len(raw) >= 8:
        value = struct.unpack("<Q", bytes(raw[:8]))[0]
    else:
        return None
    if not value:
        return None
    try:
        return _iso(_FILETIME_EPOCH + timedelta(microseconds=value / 10))
    except (OverflowError, OSError, ValueError):
        return None


def _open_hive(hive_path: Path):
    try:
        return Registry.Registry(hive_path.open("rb"))
    except Exception as exc:  # noqa: BLE001 -- a bad hive means skip it, not crash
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


def _subkey(key, name: str):
    try:
        return key.subkey(name)
    except Registry.RegistryKeyNotFoundException:
        return None


def _key_time(key) -> Optional[str]:
    try:
        return _iso(key.timestamp())
    except Exception:  # noqa: BLE001
        return None


def _value(key, name: str):
    try:
        return key.value(name).value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return None


def _default(key):
    value = _value(key, "(default)")
    return value if value is not None else _value(key, "")


def _json_safe(data):
    if isinstance(data, (bytes, bytearray)):
        return data.hex()
    if isinstance(data, datetime):
        return _iso(data)
    if isinstance(data, dict):
        return {k: _json_safe(v) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [_json_safe(v) for v in data]
    return data


_EVENT_TYPES = {"usrclass:muicache", "usrclass:photos_item_updated"}


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict,
            timestamp=None, timestamp_desc: Optional[str] = None) -> dict:
    """Without an explicit timestamp a record is timed by its key's last write."""
    if timestamp is None:
        timestamp = data.get("key_last_write_time")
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
        "data": _json_safe(data),
    }


def _parse_muicache(registry, computer_name, user, source_path, key_paths=_MUICACHE_PATHS) -> list[dict]:
    records = []
    for key_path in key_paths:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        key_time = _key_time(key)
        programs: dict = {}
        for v in key.values():
            name = v.name()
            if name.startswith("@") or name == "LangID":
                continue
            base, _, suffix = name.rpartition(".")
            field = _MUICACHE_SUFFIXES.get(suffix)
            if field is None:
                # XP layout: the value name is the program, the data its description
                base, field = name, "description"
            entry = programs.setdefault(base, {"program": base})
            entry[field] = v.value()
        for entry in programs.values():
            entry.update({"key_path": key_path, "key_last_write_time": key_time})
            records.append(_record("usrclass:muicache", computer_name, user, source_path, entry))
    return records


def _parse_clsids(registry, computer_name, user, source_path, root="", prefix="usrclass") -> list[dict]:
    records = []
    for key_path in _CLSID_PATHS:
        key_path = root + key_path
        key = _open_key(registry, key_path)
        if key is None:
            continue
        for guid_key in key.subkeys():
            data = {"clsid": guid_key.name(), "key_path": f"{key_path}\\{guid_key.name()}",
                    "default": _default(guid_key), "key_last_write_time": _key_time(guid_key)}
            for name in _CLSID_SUBKEYS:
                sub = _subkey(guid_key, name)
                if sub is None:
                    continue
                field = name.lower()
                data[field] = _default(sub)
                data[f"{field}_last_write_time"] = _key_time(sub)
                if name == "InprocServer32":
                    data["threading_model"] = _value(sub, "ThreadingModel")
            records.append(_record(f"{prefix}:clsid", computer_name, user, source_path, data))
    return records


def _command_record(key, key_path: str, extra_values: tuple, computer_name, user, source_path, prefix="usrclass") -> dict:
    data = {"key_path": key_path, "command": _default(key), "key_last_write_time": _key_time(key)}
    for name in extra_values:
        value = _value(key, name)
        if value is not None:
            data[name] = value
    return _record(f"{prefix}:shell_command", computer_name, user, source_path, data)


def _parse_shell_commands(registry, computer_name, user, source_path, root="", prefix="usrclass") -> list[dict]:
    records = []
    for cls in _SHELL_OPEN_CLASSES:
        key_path = f"{root}{cls}\\shell\\open\\command"
        key = _open_key(registry, key_path)
        if key is not None:
            records.append(_command_record(key, key_path, ("DelegateExecute",), computer_name, user, source_path, prefix))
    key_path = root + r"exefile\shell\runas\command"
    key = _open_key(registry, key_path)
    if key is not None:
        records.append(_command_record(key, key_path, ("IsolatedCommand",), computer_name, user, source_path, prefix))
    return records


def _parse_exefile_associations(registry, computer_name, user, source_path, root="", prefix="usrclass") -> list[dict]:
    records = []
    parent = _open_key(registry, root.rstrip("\\")) if root else registry.root()
    for key in parent.subkeys() if parent is not None else []:
        try:
            default = _default(key)
        except Exception:  # noqa: BLE001 -- one odd class shouldn't stop the walk
            continue
        if isinstance(default, str) and default.lower() == "exefile":
            records.append(_record(f"{prefix}:exefile_assoc", computer_name, user, source_path, {
                "key_path": root + key.name(), "default": default, "key_last_write_time": _key_time(key),
            }))
    return records


def _parse_appx_debug(registry, computer_name, user, source_path) -> list[dict]:
    records = []
    packages = _open_key(registry, _APPX_PACKAGE_PATH)
    if packages is None:
        return records
    for package in packages.subkeys():
        debug = _subkey(package, "DebugInformation")
        if debug is None:
            continue
        for entry in debug.subkeys():
            records.append(_record("usrclass:appx_debug", computer_name, user, source_path, {
                "package": package.name(), "debug_entry": entry.name(),
                "key_path": f"{_APPX_PACKAGE_PATH}\\{package.name()}\\DebugInformation\\{entry.name()}",
                "debug_path": _value(entry, "DebugPath"), "key_last_write_time": _key_time(entry),
            }))
    return records


def _parse_photos(registry, computer_name, user, source_path) -> list[dict]:
    records = []
    key = _open_key(registry, _PHOTOS_PATH)
    if key is None:
        return records
    for item in key.subkeys():
        flags = _value(item, "Flags")
        data = {
            "item": item.name(), "key_path": f"{_PHOTOS_PATH}\\{item.name()}",
            "file_path": _value(item, "FilePath"), "flags": flags,
            "media": {0x09: "removable", 0x0D: "local"}.get(flags) if isinstance(flags, int) else None,
            "last_updated_time": _filetime_to_iso(_value(item, "LastUpdatedTime")),
            "key_last_write_time": _key_time(item),
        }
        records.append(_record("usrclass:photos_item", computer_name, user, source_path, data))
        if data["last_updated_time"]:
            records.append(_record("usrclass:photos_item_updated", computer_name, user, source_path,
                                   {"item": data["item"], "file_path": data["file_path"], "key_path": data["key_path"]},
                                   timestamp=data["last_updated_time"], timestamp_desc="Last Updated"))
    return records


def run(
    usrclass_hive_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Never raises: an unreadable hive returns ([], {"ok": False})."""
    registry = _open_hive(usrclass_hive_path)
    if registry is None:
        return [], {"ok": False}
    source_path = (evidence_paths or {}).get(str(usrclass_hive_path), str(usrclass_hive_path))
    records: list[dict] = []
    for step in (_parse_muicache, _parse_clsids, _parse_shell_commands,
                 _parse_exefile_associations, _parse_appx_debug, _parse_photos):
        try:
            records += step(registry, computer_name, user, source_path)
        except Exception as exc:  # noqa: BLE001 -- one damaged key shouldn't lose the rest
            log.warning("%s failed on %s: %s: %s", step.__name__, source_path, type(exc).__name__, exc)
    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def run_ntuser(
    ntuser_hive_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """XP ShellNoRoam MUICache, which lives in NTUSER.DAT. Never raises."""
    registry = _open_hive(ntuser_hive_path)
    if registry is None:
        return [], {"ok": False}
    source_path = (evidence_paths or {}).get(str(ntuser_hive_path), str(ntuser_hive_path))
    try:
        records = _parse_muicache(registry, computer_name, user, source_path, _NTUSER_MUICACHE_PATHS)
    except Exception as exc:  # noqa: BLE001
        log.warning("_parse_muicache failed on %s: %s: %s", source_path, type(exc).__name__, exc)
        records = []
    return records, {"ok": True, "total_records": len(records), "muicache_records": len(records)}


# A machine-wide COM server in one of these folders (or named without a folder: Windows looks for it in its own) is
# Windows' or an installed program's. SOFTWARE\Classes holds every CLSID on the machine (~10-25K a host) and nothing
# read them, so only the others are kept -- and any with a ScriptletURL (scrobj-style abuse).
_USUAL_SERVER = re.compile(
    r"^(?:%(?:systemroot|windir|programfiles|programfiles\(x86\)|programw6432|commonprogramfiles"
    r"|commonprogramfiles\(x86\)|commonprogramw6432)%"
    r"|%programdata%\\microsoft\\windows defender(?:\\|$)"
    r"|(?:[a-z]:|%systemdrive%)\\(?:windows|program files|program files \(x86\)|progra~[12]"
    r"|programdata\\microsoft\\windows defender)(?:\\|$))",
    re.I)


def _server_path(value) -> Optional[str]:
    """The program or DLL a server value names: quotes and arguments dropped; None when empty."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    if v.startswith('"'):
        v = v[1:].split('"', 1)[0].strip()
        if not v:
            return None
    v = re.sub(r"^(?:\\\\\?\\|\\\?\?\\)", "", v)  # \\?\ and \??\ long-path / NT prefixes
    m = re.match(r"^(.+?\.(?:exe|dll|ocx|cpl|scr|com|sys|tlb|drv))(?:\s|$)", v, re.I)
    return (m.group(1) if m else v).strip()


def unusual_machine_clsid(data: dict) -> bool:
    """A machine-wide CLSID worth keeping: a ScriptletURL, or a server outside Windows' and installed programs'
    folders. A bare file name ("shell32.dll") is looked up in Windows' own folders: usual."""
    if data.get("scriptleturl"):
        return True
    for field in ("inprocserver32", "localserver32"):
        path = _server_path(data.get(field))
        if path and ("\\" in path or "/" in path) and not _USUAL_SERVER.match(path):
            return True
    return False


def run_software(
    software_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """SOFTWARE\\Classes: CLSIDs (only those unusual_machine_clsid keeps), shell commands, exefile associations.
    Never raises."""
    registry = _open_hive(software_hive_path)
    if registry is None:
        return [], {"ok": False}
    source_path = (evidence_paths or {}).get(str(software_hive_path), str(software_hive_path))
    records: list[dict] = []
    for step in (_parse_clsids, _parse_shell_commands, _parse_exefile_associations):
        try:
            records += step(registry, computer_name, None, source_path, root="Classes\\", prefix="classes")
        except Exception as exc:  # noqa: BLE001 -- one damaged key shouldn't lose the rest
            log.warning("%s failed on %s: %s: %s", step.__name__, source_path, type(exc).__name__, exc)
    clsids = sum(r["artifact_type"] == "classes:clsid" for r in records)
    records = [r for r in records if r["artifact_type"] != "classes:clsid" or unusual_machine_clsid(r["data"])]
    stats = {"ok": True, "total_records": len(records), "machine_clsids_seen": clsids}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def _find_usrclass(profile: Path) -> Optional[Path]:
    """<profile>\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat, matched
    case-insensitively (testdc01 has an "Appdata" profile folder)."""
    current = profile
    for part in _USRCLASS_RELATIVE:
        try:
            current = next(p for p in current.iterdir() if p.name.lower() == part.lower())
        except (StopIteration, OSError):
            return None
    return current if current.is_file() else None


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract per-user UsrClass.dat artifacts (MUICache, CLSIDs, shell commands, AppX debug, Photos).")
    parser.add_argument("usrclass_hive", type=Path, nargs="?", default=None)
    parser.add_argument("--users-dir", type=Path, default=None,
                        help="Users folder: reads <user>/AppData/Local/Microsoft/Windows/UsrClass.dat for every profile, "
                             "and <user>/NTUSER.DAT for XP MUICache")
    parser.add_argument("--ntuser-hive", type=Path, default=None, help="NTUSER.DAT: XP MUICache")
    parser.add_argument("--software-hive", type=Path, default=None, help="SOFTWARE hive: machine-wide Classes")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("--user", default=None)
    args = parser.parse_args()
    if args.usrclass_hive is None and args.users_dir is None and args.software_hive is None and args.ntuser_hive is None:
        parser.error("give a UsrClass.dat, --ntuser-hive, --users-dir or --software-hive")

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    hives = [(args.usrclass_hive, args.user)] if args.usrclass_hive else []
    ntuser_hives = [(args.ntuser_hive, args.user)] if args.ntuser_hive else []
    if args.users_dir:
        for profile in sorted(p for p in args.users_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            hive = _find_usrclass(profile)
            if hive is not None:
                hives.append((hive, profile.name))
            ntuser = next((f for f in profile.iterdir() if f.name.lower() == "ntuser.dat" and f.is_file()), None)
            if ntuser is not None:
                ntuser_hives.append((ntuser, profile.name))
    records, failed, ntuser_failed = [], [], []
    for hive, user in hives:
        hive_records, hive_stats = run(hive, computer_name=args.comp_name, user=user)
        records.extend(hive_records)
        if not hive_stats["ok"]:
            failed.append(str(hive))
    for hive, user in ntuser_hives:
        hive_records, hive_stats = run_ntuser(hive, computer_name=args.comp_name, user=user)
        records.extend(hive_records)
        if not hive_stats["ok"]:
            ntuser_failed.append(str(hive))
    software_ok = None
    if args.software_hive:
        software_records, software_stats = run_software(args.software_hive, computer_name=args.comp_name)
        records.extend(software_records)
        software_ok = software_stats["ok"]
    ok = ((bool(hives) and len(failed) < len(hives)) or bool(software_ok)
          or (bool(ntuser_hives) and len(ntuser_failed) < len(ntuser_hives)))

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = [f"UsrClass.dat could not be parsed: {h}" for h in failed]
    problems += [f"NTUSER.DAT could not be parsed: {h}" for h in ntuser_failed]
    if software_ok is False:
        problems.append(f"SOFTWARE hive could not be parsed: {args.software_hive}")
    if not hives and args.users_dir:
        problems.append("no UsrClass.dat found")
    _summarize(len(records), problems, args.output or "stdout")
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
