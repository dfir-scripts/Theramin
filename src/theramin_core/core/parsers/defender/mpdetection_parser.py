#!/usr/bin/env python3
r"""
mpdetection_parser.py
=====================
Microsoft Defender's detection logs: ProgramData\Microsoft\Windows Defender\Support\MPDetection-<date>-<time>.log
(and Microsoft Antimalware's Support folder, System Center Endpoint Protection's). Defender writes them itself, apart
from the event logs, so they keep its detections when the Windows Defender/Operational log was cleared or rolled
over.

FORMAT, as read on 20 real hosts (Windows 10, Server 2016 and 2019 domain controllers, 2017 to 2023; Defender
4.10 to 4.18): UTF-16LE with a BOM, CRLF, one event a line, each starting with its UTC time:

    2020-10-07T20:04:35.678Z Service started - Windows Defender Antivirus (77BDAF73-...)
    2020-10-07T20:04:43.933Z Version: Product 4.18.1807.18075 Service ... Engine 1.1.16500.1 AS 1.305.2289.0 AV ...
    2020-10-07T20:05:12.099Z DETECTION Backdoor:Win32/Tiny.B file:C:\Windows\addins\tiabd.exe
    2020-10-07T20:05:28.239Z DETECTION Backdoor:Win32/Tiny.B process:pid:3288,ProcessStart:132465736256496391
    2020-10-07T20:05:28.239Z DETECTION Backdoor:Win32/Tiny.B regkey:HKLM\SOFTWARE\...\TaskCache\Tree\Important updates
    2020-10-07T20:05:28.239Z DETECTION Backdoor:Win32/Tiny.B taskscheduler:C:\Windows\System32\Tasks\Important updates
    2020-10-07T20:07:27.353Z Service stopped with exit code 0x0

One record per DETECTION line (a threat and one resource it found it in: file, process, regkey, taskscheduler,
...); a detection that touched several resources is several lines at one time. The service start, stop and
signature-version lines (all the other lines seen) aren't kept: the System and Defender event logs have them.
A line of another shape is counted, not kept. Only DETECTION lines were seen (one host, six lines); a word after
DETECTION (DETECTION_ADD ...) is kept as the action, but none was seen.

Each log read also gives one defender:mpdetection_log record (no time: config): its name, its path on the volume,
its entries, the first and last entry's time and its detections -- so a log without detections still shows it was
read (the summary links every log in the evidence zip).
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("mpdetection_parser")
SOURCE_TOOL = "mpdetection_parser.py"
# The folders, relative to the volume root (matched without regard to case)
FOLDERS = ("ProgramData/Microsoft/Windows Defender/Support", "ProgramData/Microsoft/Microsoft Antimalware/Support")
_LINE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z) (\S+)(?: (.*))?$")
_KNOWN = re.compile(r"^(Service started|Service stopped|Version:)")


def _find(root: Path, rel: str) -> Optional[Path]:
    """root/rel matched part by part without regard to case (a collection or image may spell it any way)."""
    cur = root
    for part in rel.split("/"):
        try:
            cur = next((e for e in cur.iterdir() if e.name.lower() == part.lower() and e.is_dir()), None)
        except OSError:
            return None
        if cur is None:
            return None
    return cur


def log_files(volume_root: Path) -> list[Path]:
    out = []
    for rel in FOLDERS:
        folder = _find(volume_root, rel)
        if folder is not None:
            out += sorted((p for p in folder.iterdir() if p.is_file() and p.name.lower().startswith("mpdetection")
                           and p.name.lower().endswith(".log")), key=lambda p: p.name.lower())
    return out


def _process(value: str) -> dict:
    """process:pid:3288,ProcessStart:132465736256496391 -> pid, and the process's start (a FILETIME: on the real
    line, 18 minutes before the detection)."""
    out = {}
    for part in value.split(","):
        k, _, v = part.partition(":")
        if k.lower() == "pid" and v.isdigit():
            out["pid"] = int(v)
        elif k.lower() == "processstart" and v.isdigit():
            try:
                t = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(v) // 10)
                out["process_start"] = t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            except OverflowError:
                pass
    return out


def _text(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe") or (len(raw) > 1 and raw[1:2] == b"\x00"):
        return raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
    return raw.decode("utf-8", errors="replace").lstrip("\ufeff")


def parse_file(path: Path, computer_name: Optional[str], stats: dict, volume_root: Optional[Path] = None) -> list[dict]:
    records, entries, times = [], 0, []
    for n, line in enumerate(_text(path).splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        m = _LINE.match(line)
        if not m:
            stats["other_lines"] += 1
            continue
        ts, word, rest = m.group(1), m.group(2), m.group(3) or ""
        entries += 1
        times.append(ts)
        if not word.startswith("DETECTION"):
            if not _KNOWN.match(f"{word} {rest}"):
                stats["other_lines"] += 1
            continue
        threat, _, resource = rest.partition(" ")
        rtype, sep, rvalue = resource.partition(":")
        if not sep:
            rtype, rvalue = None, resource
        data = {"action": word, "threat": threat or None, "resource_type": rtype, "resource": rvalue or None,
                "log_file": path.name, "line": n}
        if rtype == "process":
            data.update(_process(rvalue))
        records.append({
            "timestamp": ts,
            "timestamp_desc": "Detection Time", "kind": "event", "artifact_type": "defender:mpdetection",
            "computer_name": computer_name, "user": None, "source_tool": SOURCE_TOOL, "source_path": str(path),
            "data": data})
    stats["detections"] += len(records)
    try:
        volume_path = path.relative_to(volume_root).as_posix() if volume_root else None
    except ValueError:
        volume_path = None
    records.append({
        "timestamp": None, "timestamp_desc": None, "kind": "config", "artifact_type": "defender:mpdetection_log",
        "computer_name": computer_name, "user": None, "source_tool": SOURCE_TOOL, "source_path": str(path),
        "data": {"log_file": path.name, "volume_path": volume_path, "size": path.stat().st_size, "entries": entries,
                 "first_entry": min(times) if times else None, "last_entry": max(times) if times else None,
                 "detections": len(records)}})
    return records


def run(volume_root: Optional[Path], files: list[Path], computer_name: Optional[str] = None) -> tuple[list, dict]:
    stats = {"files": 0, "detections": 0, "other_lines": 0}
    paths = (log_files(volume_root) if volume_root else []) + list(files)
    records = []
    for p in paths:
        try:
            records += parse_file(p, computer_name, stats, volume_root)
            stats["files"] += 1
        except OSError as exc:
            log.warning("%s: %s", p, exc)
    return records, stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Microsoft Defender's detection logs (Support\\MPDetection-*.log).")
    parser.add_argument("--volume-root", type=Path, default=None, help="The Windows volume's root")
    parser.add_argument("files", nargs="*", type=Path, help="MPDetection logs given directly")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.volume_root, args.files, args.comp_name)
    name = Path(sys.argv[0]).name
    if not stats["files"]:
        print(f"{name}: no MPDetection log found", file=sys.stderr)
        return
    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()
    other = f"; {stats['other_lines']} line(s) of another shape not kept" if stats["other_lines"] else ""
    print(f"{name}: {len(records)} records -> {args.output or 'stdout'} ({stats['detections']} detection(s) in "
          f"{stats['files']} log file(s){other})", file=sys.stderr)


if __name__ == "__main__":
    main()
