#!/usr/bin/env python3
r"""
cloud_parser.py
==================
Per-user (NTUSER.DAT) cloud and modern-Windows registry entries:

  - PackagedAppXDebug: a debugger registered for a UWP package (its
    default value is the debugger command line), as RegRipper's appx.pl
    reads it. AppX ActivatableClasses DebugPath is in UsrClass.dat
    (usrclass_parser.py).
  - OneDrive: the client key and each Accounts\<Personal|BusinessN>
    subkey, every value verbatim. ClientFirstSignInTimestamp (and the
    other times RegRipper's onedrive.pl prints) are Unix epoch seconds.
  - WSL (Lxss): the Lxss key and each distribution subkey, every value
    verbatim, with the names RegRipper's lxss.pl prints.
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("cloud_parser")
SOURCE_TOOL = "cloud_parser.py"

_PACKAGED_APPX_DEBUG_PATH = r"Software\Microsoft\Windows\CurrentVersion\PackagedAppXDebug"
_ONEDRIVE_PATH = r"Software\Microsoft\OneDrive"
_ONEDRIVE_ACCOUNTS_PATH = r"Software\Microsoft\OneDrive\Accounts"
_LXSS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Lxss"

# onedrive.pl's decoded times, plus LastAttemptedSignInTime.
_ONEDRIVE_TIMES = ["ClientFirstSignInTimestamp", "NextOneRmUpdateTime", "NextMigrationScan", "LastAttemptedSignInTime"]
_ONEDRIVE_EVENTS = {"ClientFirstSignInTimestamp": "First Sign In", "LastAttemptedSignInTime": "Last Sign In Attempt"}

_WSL_FIELDS = ["DistributionName", "BasePath", "Version", "State", "Flags", "DefaultUid", "KernelCommandLine",
               "PackageFamilyName"]

_EVENT_TYPES = {"cloud:onedrive_event"}


def _open_hive(hive_path: Path) -> Optional[Registry.Registry]:
    try:
        return Registry.Registry(hive_path.open("rb"))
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


def _json_safe_data(data):
    if isinstance(data, (bytes, bytearray)):
        return data.hex()
    if isinstance(data, dict):
        return {k: _json_safe_data(v) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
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


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def _unix_to_iso(raw) -> Optional[str]:
    if isinstance(raw, (bytes, bytearray)):
        raw = struct.unpack("<Q", bytes(raw[:8]))[0] if len(raw) >= 8 else None
    if not isinstance(raw, int) or raw <= 0:
        return None
    try:
        return datetime.fromtimestamp(raw, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict, timestamp=None,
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
        "user": user,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


def _values_by_name(values: list[dict]) -> dict:
    return {v["name"]: v["value"] for v in values}


def _subkeys(key) -> list:
    try:
        return list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate subkeys of %s: %s", key.path(), exc)
        return []


def _parse_packaged_appx_debug(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _PACKAGED_APPX_DEBUG_PATH)
    if key is None:
        return []
    records: list[dict] = []
    for sub in _subkeys(key):
        values = _dump_key_values(sub)
        named = _values_by_name(values)
        records.append(_record("cloud:packaged_appx_debug", computer_name, user, source_path, {
            "key_path": f"{_PACKAGED_APPX_DEBUG_PATH}\\{sub.name()}",
            "package_full_name": sub.name(),
            "debugger": named.get("(default)", named.get("")),
            "values": values,
            "key_last_write_time": _key_time(sub),
        }))
    return records


def _parse_onedrive(registry, user, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    key = _open_key(registry, _ONEDRIVE_PATH)
    if key is None:
        return records
    values = _dump_key_values(key)
    named = _values_by_name(values)
    records.append(_record("cloud:onedrive_config", computer_name, user, source_path, {
        "key_path": _ONEDRIVE_PATH,
        "UserFolder": named.get("UserFolder"),
        "Version": named.get("Version"),
        "values": values,
        "key_last_write_time": _key_time(key),
    }))

    accounts_key = _open_key(registry, _ONEDRIVE_ACCOUNTS_PATH)
    for sub in _subkeys(accounts_key) if accounts_key is not None else []:
        values = _dump_key_values(sub)
        named = _values_by_name(values)
        times = {name: _unix_to_iso(named.get(name)) for name in _ONEDRIVE_TIMES if name in named}
        config = _record("cloud:onedrive_account", computer_name, user, source_path, {
            "key_path": f"{_ONEDRIVE_ACCOUNTS_PATH}\\{sub.name()}",
            "account_type": sub.name(),
            "UserEmail": named.get("UserEmail"),
            "UserCID": named.get("UserCID"),
            "UserFolder": named.get("UserFolder"),
            "times": times,
            "values": values,
            "key_last_write_time": _key_time(sub),
        })
        records.append(config)
        for name, desc in _ONEDRIVE_EVENTS.items():
            if times.get(name):
                records.append(_record("cloud:onedrive_event", computer_name, user, source_path, {
                    "key_path": f"{_ONEDRIVE_ACCOUNTS_PATH}\\{sub.name()}",
                    "account_type": sub.name(),
                    "UserEmail": named.get("UserEmail"),
                    "value_name": name,
                    "value": named.get(name),
                    "key_last_write_time": _key_time(sub),
                }, timestamp=times[name], timestamp_desc=desc))
    return records


def _parse_wsl(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _LXSS_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    default_distribution = _values_by_name(values).get("DefaultDistribution")
    records = [_record("cloud:wsl_config", computer_name, user, source_path, {
        "key_path": _LXSS_PATH,
        "DefaultDistribution": default_distribution,
        "values": values,
        "key_last_write_time": _key_time(key),
    })]
    for sub in _subkeys(key):
        values = _dump_key_values(sub)
        named = _values_by_name(values)
        records.append(_record("cloud:wsl_distribution", computer_name, user, source_path, {
            "key_path": f"{_LXSS_PATH}\\{sub.name()}",
            "distro_guid": sub.name(),
            "is_default": sub.name() == default_distribution,
            **{name: named.get(name) for name in _WSL_FIELDS},
            "values": values,
            "key_last_write_time": _key_time(sub),
        }))
    return records


def parse_ntuser(
    ntuser_hive_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Never raises."""
    registry = _open_hive(ntuser_hive_path)
    if registry is None:
        return [], {"ok": False}

    source_path = (evidence_paths or {}).get(str(ntuser_hive_path), str(ntuser_hive_path))
    records: list[dict] = []
    records += _parse_packaged_appx_debug(registry, user, computer_name, source_path)
    records += _parse_onedrive(registry, user, computer_name, source_path)
    records += _parse_wsl(registry, user, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def run(
    user_profiles: Optional[dict] = None, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Runs parse_ntuser() for every profile's NTUSER.DAT."""
    all_records: list[dict] = []
    total_stats: dict = {"ok": False, "users_checked": 0}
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
    parser = argparse.ArgumentParser(description="Extract per-user cloud/modern-Windows registry entries (AppX debug hooks, OneDrive, WSL).")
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
        hive_records, hive_stats = parse_ntuser(hive, computer_name=args.comp_name, user=user)
        records.extend(hive_records)
        if not hive_stats["ok"]:
            failed.append(str(hive))
    ok = bool(hives) and len(failed) < len(hives)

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
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
