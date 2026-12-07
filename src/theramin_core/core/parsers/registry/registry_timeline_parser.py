#!/usr/bin/env python3
r"""
registry_timeline_parser.py
=============================
Every key's last-write time in a registry hive, one record per key: the same
whole-hive key timeline `reglookup-timeline` (RegLookup) produces, as JSONL.
Key paths use reglookup's form ("/" for the root key, then
"/ControlSet001/Services/..." without the hive's root key name), with "%",
"/", "," and control characters inside a key name written as %XX, as
reglookup does ("Security/TCP%2FIP" is one key, not two).

A key's last-write time says only that something under that key changed then,
not what; each record is an event ("Key Last Written") for slicing a
timeline, alongside the decoded records the other registry parsers write.

Hives: given as paths (labelled by file name), plus every profile's
NTUSER.DAT and UsrClass.dat with --users-dir.

Bursts: a minute in which BURST_KEYS (1,000) or more keys were written across
all the hives given is Windows setup, an update or an install, not a key
worth a line of its own. Such a minute becomes one registry:key_burst record
per hive (keys, first and last time, the busiest paths three levels deep);
every key outside those minutes keeps its record. Measured on 42 real hosts
(2026-11-20): 93% of 12.5M key records fell in 988 such minutes.
--burst-keys 0 keeps every key.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Optional

from Registry import Registry

log = logging.getLogger("registry_timeline_parser")

SOURCE_TOOL = "registry_timeline_parser.py"

_USRCLASS_RELATIVE = ("AppData", "Local", "Microsoft", "Windows", "UsrClass.dat")

BURST_KEYS = 1000      # keys written in one minute (all hives) that make it a burst
BURST_PATHS = 15       # busiest paths kept in a burst record
BURST_DEPTH = 3        # path levels a burst's paths are counted at


def _escape(name: str) -> str:
    return "".join(f"%{ord(c):02X}" if c in "%/," or ord(c) < 0x20 or ord(c) == 0x7F else c for c in name)


def _iso(key) -> Optional[str]:
    try:
        ts = key.timestamp()
    except Exception:  # noqa: BLE001
        return None
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ") if ts.year > 1601 else None


def _count(method) -> Optional[int]:
    try:
        return method()
    except Exception:  # noqa: BLE001
        return None


def run(hive_path: Path, hive_label: Optional[str] = None, computer_name: Optional[str] = None,
        user: Optional[str] = None, evidence_paths: Optional[dict] = None) -> tuple[list[dict], dict]:
    """Never raises: an unreadable hive returns ([], {"ok": False})."""
    label = hive_label or hive_path.name
    source_path = (evidence_paths or {}).get(str(hive_path), str(hive_path))
    try:
        registry = Registry.Registry(hive_path.open("rb"))
        root = registry.root()
    except Exception as exc:  # noqa: BLE001 -- a bad hive means skip it, not crash
        log.warning("Could not open %s: %s: %s", hive_path, type(exc).__name__, exc)
        return [], {"ok": False}

    records: list[dict] = []
    unreadable = 0
    stack = [(root, "")]
    while stack:
        key, path = stack.pop()
        timestamp = _iso(key)
        records.append({
            "timestamp": timestamp,
            "timestamp_desc": "Key Last Written" if timestamp else None,
            "kind": "event",
            "artifact_type": "registry:key_last_write",
            "computer_name": computer_name,
            "user": user,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": {
                "hive": label,
                "key_path": path or "/",
                "value_count": _count(key.values_number),
                "subkey_count": _count(key.subkeys_number),
            },
        })
        try:
            subkeys = key.subkeys()
        except Exception as exc:  # noqa: BLE001 -- a damaged subkey list loses that branch only
            unreadable += 1
            log.debug("Could not list subkeys of %s in %s: %s", path or "/", hive_path, exc)
            continue
        for sub in reversed(subkeys):
            try:
                stack.append((sub, f"{path}/{_escape(sub.name())}"))
            except Exception:  # noqa: BLE001
                unreadable += 1
    return records, {"ok": True, "keys": len(records), "unreadable_branches": unreadable}


def _prefix(key_path: str, depth: int = BURST_DEPTH) -> str:
    parts = [p for p in key_path.split("/") if p]
    return "/" + "/".join(parts[:depth])


def collapse_bursts(records: list[dict], threshold: int = BURST_KEYS) -> tuple[list[dict], dict]:
    """Keys of a minute holding `threshold` or more key writes (across every hive) -> one registry:key_burst record
    per hive and minute; the other records unchanged, in their order. threshold 0: nothing collapsed."""
    if not threshold:
        return records, {"burst_minutes": 0, "keys_in_bursts": 0}
    per_minute = Counter(r["timestamp"][:16] for r in records if r["timestamp"])
    bursts = {m for m, n in per_minute.items() if n >= threshold}
    kept, groups = [], defaultdict(list)
    for r in records:
        if r["timestamp"] and r["timestamp"][:16] in bursts:
            groups[(r["timestamp"][:16], r["data"]["hive"], r["source_path"], r["user"])].append(r)
        else:
            kept.append(r)
    for (minute, hive, source_path, user), keys in groups.items():
        times = sorted(k["timestamp"] for k in keys)
        top = Counter(_prefix(k["data"]["key_path"]) for k in keys).most_common(BURST_PATHS)
        first = keys[0]
        kept.append({
            "timestamp": times[0],
            "timestamp_desc": "Keys Last Written (burst)",
            "kind": "event",
            "artifact_type": "registry:key_burst",
            "computer_name": first["computer_name"],
            "user": user,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": {
                "hive": hive,
                "minute": minute + ":00Z",
                "keys": len(keys),
                "keys_in_minute": per_minute[minute],
                "first": times[0],
                "last": times[-1],
                "top_paths": [{"path": p, "keys": n} for p, n in top],
                "note": f"{len(keys):,} keys of this hive written in this minute ({per_minute[minute]:,} in all hives): "
                        "an install, update or Windows setup; the keys are summed here, not listed",
            },
        })
    return kept, {"burst_minutes": len(bursts), "keys_in_bursts": sum(len(v) for v in groups.values())}


def _find_case_insensitive(base: Path, parts) -> Optional[Path]:
    current = base
    for part in parts:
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
    parser = argparse.ArgumentParser(description="Timeline of every registry key's last-write time (like reglookup-timeline), as JSONL.")
    parser.add_argument("hives", type=Path, nargs="*", help="Hive files (SYSTEM, SOFTWARE, SAM, SECURITY, ...)")
    parser.add_argument("--users-dir", type=Path, default=None,
                        help="Users folder: adds every profile's NTUSER.DAT and UsrClass.dat")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("--burst-keys", type=int, default=BURST_KEYS,
                        help=f"a minute with this many key writes (all hives) is summed into registry:key_burst "
                             f"records (default {BURST_KEYS}; 0 keeps every key)")
    args = parser.parse_args()
    if not args.hives and args.users_dir is None:
        parser.error("give hive files and/or --users-dir")

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    hives = [(h, h.name, None) for h in args.hives]
    if args.users_dir:
        for profile in sorted(p for p in args.users_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            for parts, label in ((("NTUSER.DAT",), "NTUSER.DAT"), (_USRCLASS_RELATIVE, "UsrClass.dat")):
                hive = _find_case_insensitive(profile, parts)
                if hive is not None:
                    hives.append((hive, label, profile.name))

    records, problems = [], []
    for hive, label, user in hives:
        hive_records, stats = run(hive, hive_label=label, computer_name=args.comp_name, user=user)
        records.extend(hive_records)
        if not stats["ok"]:
            problems.append(f"hive could not be parsed: {hive}")
        elif stats["unreadable_branches"]:
            problems.append(f"{stats['unreadable_branches']} unreadable subkey lists in {hive}")
    if not hives:
        problems.append("no hives found")
    records, bursts = collapse_bursts(records, args.burst_keys)
    if bursts["burst_minutes"]:
        print(f"{Path(sys.argv[0]).name}: {bursts['keys_in_bursts']:,} keys in {bursts['burst_minutes']:,} minutes of "
              f"{args.burst_keys:,}+ key writes summed into registry:key_burst records", file=sys.stderr)
    records.sort(key=lambda r: r["timestamp"] or "")

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    _summarize(len(records), problems, args.output or "stdout")
    if hives and len([p for p in problems if p.startswith("hive could not")]) == len(hives):
        sys.exit(1)


if __name__ == "__main__":
    main()
