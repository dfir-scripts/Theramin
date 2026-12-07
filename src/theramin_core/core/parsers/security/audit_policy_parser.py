#!/usr/bin/env python3
r"""
audit_policy_parser.py
========================
Extracts the effective audit policy (SECURITY\Policy\PolAdtEv) and the
LSA Secrets key's last-write time and entry names (SECURITY\Policy\Secrets).

PolAdtEv layout from dissect.target's auditpol plugin
(fox-it/dissect.target, plugins/os/windows/regf/auditpol.py, AGPL-3.0):
a 12-byte header (number of categories at 4, offset of the per-category
subcategory counts at 8), then one 16-bit setting per subcategory.
Category/subcategory names and order as there; they agree with RegRipper's
auditpol.pl (H. Carvey) for Windows 8.1 and later. Windows XP's layout
(no counts) is from Volatility's auditpol.py.

Secrets: the key and its subkey names only, as RegRipper's secrets.pl
reports; lsa_secrets_parser.py decrypts the contents.
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
from pathlib import Path
from typing import Optional

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("audit_policy_parser")
SOURCE_TOOL = "audit_policy_parser.py"

_SETTINGS = {0: "No Auditing", 1: "Success", 2: "Failure", 3: "Success and Failure"}

_CATEGORIES = [
    ("System", [
        "Security State Change", "Security System Extension", "System Integrity", "IPsec Driver",
        "Other System Events",
    ]),
    ("Logon/Logoff", [
        "Logon", "Logoff", "Account Lockout", "IPsec Main Mode", "Special Logon", "IPsec Quick Mode",
        "IPsec Extended Mode", "Other Logon/Logoff Events", "Network Policy Server", "User / Device Claims",
        "Group Membership",
    ]),
    ("Object Access", [
        "File System", "Registry", "Kernel Object", "SAM", "Other Object Access Events",
        "Certification Services", "Application Generated", "Handle Manipulation", "File Share",
        "Filtering Platform Packet Drop", "Filtering Platform Connection", "Detailed File Share",
        "Removable Storage", "Central Policy Staging",
    ]),
    ("Privilege Use", ["Sensitive Privilege Use", "Non Sensitive Privilege Use", "Other Privilege Use Events"]),
    ("Detailed Tracking", [
        "Process Creation", "Process Termination", "DPAPI Activity", "RPC Events", "Plug and Play Events",
        "Token Right Adjusted Events",
    ]),
    ("Policy Change", [
        "Audit Policy Change", "Authentication Policy Change", "Authorization Policy Change",
        "MPSSVC Rule-Level Policy Change", "Filtering Platform Policy Change", "Other Policy Change Events",
    ]),
    ("Account Management", [
        "User Account Management", "Computer Account Management", "Security Group Management",
        "Distribution Group Management", "Application Group Management", "Other Account Management Events",
    ]),
    ("DS Access", [
        "Directory Service Access", "Directory Service Changes", "Directory Service Replication",
        "Detailed Directory Service Replication",
    ]),
    ("Account Logon", [
        "Credential Validation", "Kerberos Service Ticket Operations", "Other Account Logon Events",
        "Kerberos Authentication Service",
    ]),
]

# Volatility auditpol_type_xp: one DWORD per category.
_FIELDS_XP = [
    ("System", 0x4), ("Logon Events", 0x8), ("Object Access", 0xc), ("Privilege Use", 0x10),
    ("Process Tracking", 0x14), ("Policy Change", 0x18), ("Account Management", 0x1c),
    ("Directory Service Access", 0x20), ("Account Logon Events", 0x24),
]


def _setting(value: int) -> str:
    return _SETTINGS.get(value, f"Unknown (0x{value:x})")


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def decode_poladtev(raw: bytes) -> tuple[list[dict], dict]:
    """Returns (settings, layout). Raises ValueError when the header's
    counts don't describe the data."""
    if len(raw) < 12:
        raise ValueError(f"PolAdtEv is {len(raw)} bytes")
    num_categories = struct.unpack_from("<H", raw, 4)[0]
    counts_offset = struct.unpack_from("<H", raw, 8)[0]
    if not 0 < num_categories <= len(_CATEGORIES) or counts_offset + 2 * num_categories > len(raw):
        raise ValueError(f"header: {num_categories} categories, counts at 0x{counts_offset:x}, {len(raw)} bytes")
    counts = struct.unpack_from(f"<{num_categories}H", raw, counts_offset)
    if 12 + 2 * sum(counts) > counts_offset:
        raise ValueError(f"{sum(counts)} subcategories don't fit before 0x{counts_offset:x}")

    settings: list[dict] = []
    offset = 12
    for (category, names), count in zip(_CATEGORIES, counts):
        for i in range(count):
            value = struct.unpack_from("<H", raw, offset)[0]
            settings.append({
                "category": category,
                "subcategory": names[i] if i < len(names) else f"Unknown (position {i + 1})",
                "setting": _setting(value),
                "value": value,
                "offset": offset,
            })
            offset += 2
    layout = {"subcategory_counts": dict(zip((c for c, _ in _CATEGORIES), counts))}
    return settings, layout


def _decode_xp(raw: bytes) -> list[dict]:
    settings = []
    for category, offset in _FIELDS_XP:
        if offset + 4 <= len(raw):
            value = struct.unpack_from("<I", raw, offset)[0]
            settings.append({"category": category, "subcategory": None, "setting": _setting(value),
                             "value": value, "offset": offset})
    return settings


def get_current_build(software_hive_path: Path) -> Optional[int]:
    """CurrentBuild from SOFTWARE, used only to recognise Windows XP's
    layout. None if unavailable."""
    try:
        registry = Registry.Registry(software_hive_path.open("rb"))
        return int(registry.open("Microsoft\\Windows NT\\CurrentVersion").value("CurrentBuild").value())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read CurrentBuild from %s: %s", software_hive_path, exc)
        return None


def _record(artifact_type: str, computer_name, source_path: str, data: dict) -> dict:
    timestamp = data.get("key_last_write_time")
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


def _default_value(key):
    for name in ("(default)", ""):
        try:
            return key.value(name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            continue
    return None


def parse_audit_policy(registry, current_build: Optional[int], computer_name, source_path: str) -> tuple[list[dict], dict]:
    stats: dict = {"audit_policy_ok": False}
    try:
        key = registry.open("Policy\\PolAdtEv")
    except Registry.RegistryKeyNotFoundException:
        stats["problem"] = "SECURITY\\Policy\\PolAdtEv not found"
        return [], stats
    raw = _default_value(key)
    if not isinstance(raw, (bytes, bytearray)):
        stats["problem"] = "SECURITY\\Policy\\PolAdtEv has no binary default value"
        return [], stats
    raw = bytes(raw)

    data: dict = {"raw_length": len(raw)}
    try:
        settings, layout = decode_poladtev(raw)
        data.update(layout)
    except ValueError as exc:
        if current_build is not None and current_build <= 2600:
            settings = _decode_xp(raw)
            data["layout"] = "Windows XP"
        else:
            settings = []
            data["decode_error"] = str(exc)
            data["raw_hex"] = raw.hex()
            stats["problem"] = f"PolAdtEv layout not recognised ({exc})"
    unknown = [f"{s['category']}: {s['subcategory']}" for s in settings if s["subcategory"] and s["subcategory"].startswith("Unknown")]
    if unknown:
        data["raw_hex"] = raw.hex()
        stats["problem"] = f"PolAdtEv has {len(unknown)} subcategory(ies) with no known name: {', '.join(unknown)}"
    data["settings"] = settings
    data["unknown_subcategories"] = unknown
    data["key_path"] = "Policy\\PolAdtEv"
    data["key_last_write_time"] = _key_time(key)

    stats["audit_policy_ok"] = bool(settings)
    stats["subcategories_decoded"] = len(settings)
    return [_record("security:audit_policy", computer_name, source_path, data)], stats


def parse_secrets_key(registry, computer_name, source_path: str) -> list[dict]:
    try:
        key = registry.open("Policy\\Secrets")
    except Registry.RegistryKeyNotFoundException:
        return []
    secrets = [{"name": sub.name(), "key_last_write_time": _key_time(sub)} for sub in key.subkeys()]
    return [_record("security:lsa_secrets_key", computer_name, source_path, {
        "key_path": "Policy\\Secrets", "secret_count": len(secrets), "secrets": secrets,
        "key_last_write_time": _key_time(key),
    })]


def run(
    security_hive_path: Path,
    current_build: Optional[int] = None,
    computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Never raises."""
    source_path = (evidence_paths or {}).get(str(security_hive_path), str(security_hive_path))
    try:
        registry = Registry.Registry(security_hive_path.open("rb"))
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not open %s: %s: %s", security_hive_path, type(exc).__name__, exc)
        return [], {"ok": False, "problem": f"SECURITY hive could not be opened: {security_hive_path}"}

    records, stats = parse_audit_policy(registry, current_build, computer_name, source_path)
    secrets = parse_secrets_key(registry, computer_name, source_path)
    records += secrets
    stats["secrets_key_found"] = bool(secrets)
    stats["ok"] = stats["audit_policy_ok"] or bool(secrets)
    return records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract the audit policy and LSA Secrets key from a SECURITY hive.")
    parser.add_argument("security_hive", type=Path)
    parser.add_argument("--software-hive", type=Path, default=None, help="SOFTWARE hive, to recognise Windows XP's layout")
    parser.add_argument("--current-build", type=int, default=None, help="OS CurrentBuild, instead of --software-hive")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    current_build = args.current_build
    if current_build is None and args.software_hive:
        current_build = get_current_build(args.software_hive)
    records, stats = run(args.security_hive, current_build=current_build, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = [stats["problem"]] if stats.get("problem") else []
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
