#!/usr/bin/env python3
r"""
services_parser.py -- Windows Services from SYSTEM\ControlSet00N\Services.

Runs as a standalone script, installed as th_services_parser.py.

Credits:
  - A rewrite of dfir-scripts' Python-Registry/winservices.py.
  - Fields compared with RegRipper's services.pl/svc.pl/svcdll.pl (H. Carvey)
    and RECmd's Services plugin (Eric Zimmerman, RegistryPlugins).
  - FailureCommand/FailureActions/DelayedAutostart: Microsoft's
    SERVICE_FAILURE_ACTIONS and SERVICE_DELAYED_AUTO_START_INFO docs;
    FailureActions is kept as raw hex.
  - Hive access via python-registry, Willi Ballenthin (pip install python-registry).
  - Start/Type values from Microsoft's winnt.h / winsvc.h constants.

Usage:
    services_parser.py SYSTEM -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from pathlib import Path
from typing import Optional

from Registry import Registry

log = logging.getLogger("services_parser")
SOURCE_TOOL = "services_parser.py (python-registry)"

START_TYPES = {0: "Boot", 1: "System", 2: "AutoStart", 3: "Manual", 4: "Disabled"}
SERVICE_TYPES = {
    1: "Kernel_Driver", 2: "File_System_Driver", 4: "Adapter_Driver", 8: "File_System_Driver",
    16: "Own_Process", 32: "Share_Process", 256: "Interactive", 272: "Own_Process", 288: "Share_Process",
    64: "User_Service", 80: "User_Own_Process", 96: "User_Share_Process",
    128: "UserService_Instance",
    208: "UserService_Instance_Own_Process", 224: "UserService_Instance_Share_Process",
    512: "Pkg_Service", 528: "Pkg_Service_Own_Process",
}


def _get_value(key, name: str):
    try:
        return key.value(name).value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return None


def _get_subkey(key, name: str):
    try:
        return key.subkey(name)
    except Registry.RegistryKeyNotFoundException:
        return None


def _key_timestamp(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read timestamp for %s: %s", key.name(), exc)
        return None


def _multi_sz(value):
    """python-registry keeps a REG_MULTI_SZ's empty terminator strings."""
    if isinstance(value, list):
        return [item for item in value if item]
    return value


def _json_safe(value):
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    return value


def _get_current_control_set(registry) -> Optional[int]:
    try:
        select = registry.open("Select")
        return select.value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return None


def parse_hive(
    system_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse Services from a SYSTEM hive. Never raises; stats["ok"] is False on failure.
    `system_hive_path` may be a pathlib.Path or a dissect virtual path."""
    stats = {"ok": False, "services_parsed": 0}
    source_path = (evidence_paths or {}).get(str(system_hive_path), str(system_hive_path))
    try:
        fh = system_hive_path.open("rb")
        registry = Registry.Registry(fh)
    except Exception as exc:  # noqa: BLE001 -- a malformed hive raises struct.error, among others
        log.warning("Could not open %s: %s: %s", system_hive_path, type(exc).__name__, exc)
        return [], stats

    current = _get_current_control_set(registry)
    if current is None:
        return [], stats

    control_set = f"ControlSet{current:03d}"
    try:
        services_key = registry.open(f"{control_set}\\Services")
    except Registry.RegistryKeyNotFoundException as exc:
        log.warning("Could not open %s\\Services: %s", control_set, exc)
        return [], stats

    def record(artifact_type: str, timestamp: Optional[str], data: dict) -> dict:
        return {
            "timestamp": timestamp,
            "timestamp_desc": "Key Last Written" if timestamp else None,
            "kind": "config",
            "artifact_type": artifact_type,
            "computer_name": computer_name,
            "user": None,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": data,
        }

    records: list[dict] = []
    for service in services_key.subkeys():
        try:
            service_name = service.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a service subkey name: %s", exc)
            continue

        key_last_write = _key_timestamp(service)
        start_code = _get_value(service, "Start")
        type_code = _get_value(service, "Type")
        parameters = _get_subkey(service, "Parameters")
        parameters_time = _key_timestamp(parameters) if parameters is not None else None
        service_dll = _get_value(parameters, "ServiceDll") if parameters is not None else None
        failure_actions = _get_value(service, "FailureActions")

        service_key_path = f"{control_set}\\Services\\{service_name}"
        records.append(record("windows_service", key_last_write, {
            "key_path": service_key_path,
            "service_name": service_name,
            "display_name": _get_value(service, "DisplayName"),
            "description": _get_value(service, "Description"),
            "image_path": _get_value(service, "ImagePath"),
            "service_dll": service_dll,
            "service_dll_on_service_key": _get_value(service, "ServiceDll"),
            "start_code": start_code,
            "start_type": START_TYPES.get(start_code, f"Unknown({start_code})") if start_code is not None else None,
            "delayed_autostart": _get_value(service, "DelayedAutostart"),
            "type_code": type_code,
            "service_type": SERVICE_TYPES.get(type_code, f"Unknown({type_code})") if type_code is not None else None,
            "group": _get_value(service, "Group"),
            "object_name": _get_value(service, "ObjectName"),
            "required_privileges": _multi_sz(_get_value(service, "RequiredPrivileges")),
            "failure_command": _get_value(service, "FailureCommand"),
            "failure_actions_raw": _json_safe(failure_actions),
            "control_set": control_set,
            "key_last_write_time": key_last_write,
            "parameters_key_last_write_time": parameters_time,
        }))
        stats["services_parsed"] += 1

        if service_dll is not None:
            records.append(record("windows_service_dll", parameters_time, {
                "key_path": f"{service_key_path}\\Parameters",
                "service_name": service_name,
                "service_dll": service_dll,
                "control_set": control_set,
                "key_last_write_time": parameters_time,
            }))

    stats["ok"] = True
    return records, stats


def run(
    system_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    return parse_hive(system_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)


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
    parser = argparse.ArgumentParser(description="Parse Windows Services from a SYSTEM registry hive.")
    parser.add_argument("system_hive", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.system_hive, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("SYSTEM hive could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
