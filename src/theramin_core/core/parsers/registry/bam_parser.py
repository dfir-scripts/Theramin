#!/usr/bin/env python3
r"""
bam_parser.py -- BAM/DAM (Background/Desktop Activity Moderator) from a SYSTEM hive.

Reads SYSTEM\ControlSet00N\Services\{bam,dam}\[State\]UserSettings\<SID>.

Runs as a standalone script, installed as th_bam_parser.py.

Credits:
  - A rewrite of dfir-scripts' Python-Registry/bamdam2tln.py.
  - Value layout (first 8 of 24 bytes are the FILETIME) per dfir.ru's
    "BAM internals" post.
  - Compared with RegRipper's bam.pl; timestamp_desc from Plaso's timeliner.yaml.
  - Hive access via python-registry, Willi Ballenthin (pip install python-registry).

Usage:
    bam_parser.py SYSTEM -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from Registry import Registry

log = logging.getLogger("bam_parser")
SOURCE_TOOL = "bam_parser.py (python-registry)"

REG_BINARY = 3
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _filetime_bytes_to_iso(raw: bytes) -> Optional[str]:
    """FILETIME from the first 8 bytes of a BAM value."""
    if len(raw) < 8:
        return None
    value = int.from_bytes(raw[0:8], byteorder="little", signed=False)
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + __import__("datetime").timedelta(microseconds=value / 10)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (OverflowError, OSError, ValueError):
        return None


def _key_timestamp(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read timestamp for %s: %s", key.name(), exc)
        return None


def _get_current_control_set(registry) -> Optional[int]:
    try:
        select = registry.open("Select")
        return select.value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return None


def _get_computer_name(registry, current: int) -> Optional[str]:
    try:
        cname_key = registry.open(f"ControlSet{current:03d}\\Control\\ComputerName\\ComputerName")
        return cname_key.value("ComputerName").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
        return None


def parse_hive(
    system_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse BAM and DAM from a SYSTEM hive. Never raises; stats["ok"] is False on failure.
    `system_hive_path` may be a pathlib.Path or a dissect virtual path."""
    stats = {"ok": False, "moderators_found": [], "records_parsed": 0}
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

    resolved_computer_name = computer_name or _get_computer_name(registry, current)

    records: list[dict] = []
    for moderator in ("bam", "dam"):
        # Newer builds use ...\State\UserSettings, older ones ...\UserSettings.
        moderator_key = moderator_path = None
        for suffix in (f"{moderator}\\State\\UserSettings", f"{moderator}\\UserSettings"):
            try:
                moderator_path = f"ControlSet{current:03d}\\Services\\{suffix}"
                moderator_key = registry.open(moderator_path)
                break
            except Registry.RegistryKeyNotFoundException:
                continue
        if moderator_key is None:
            continue  # normal: a hive usually has only one of bam/dam

        stats["moderators_found"].append(moderator)
        for sid_key in moderator_key.subkeys():
            try:
                user_sid = sid_key.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a SID subkey name under %s: %s", moderator, exc)
                continue
            key_last_write = _key_timestamp(sid_key)

            for value in sid_key.values():
                try:
                    if value.value_type() != REG_BINARY:
                        continue
                    executable_path = value.name()
                    run_timestamp = _filetime_bytes_to_iso(value.raw_data())
                except Exception as exc:  # noqa: BLE001
                    log.warning("Could not read a %s value under SID %s: %s", moderator, user_sid, exc)
                    continue

                records.append({
                    "timestamp": run_timestamp,
                    "timestamp_desc": "Last Time Executed" if run_timestamp else None,
                    "kind": "event",
                    "artifact_type": moderator,  # "bam" or "dam"
                    "computer_name": resolved_computer_name,
                    "user": user_sid,
                    "source_tool": SOURCE_TOOL,
                    "source_path": source_path,
                    "data": {
                        "key_path": f"{moderator_path}\\{user_sid}",
                        "user_sid": user_sid,
                        "executable_path": executable_path,
                        "run_timestamp": run_timestamp,
                        "key_last_write_time": key_last_write,
                    },
                })
                stats["records_parsed"] += 1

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
    parser = argparse.ArgumentParser(description="Parse BAM/DAM from a SYSTEM registry hive.")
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
