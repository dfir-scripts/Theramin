#!/usr/bin/env python3
r"""
setupapi_log_parser.py
=========================
Parses the device installation text log, $windir\inf\setupapi.dev.log --
real, independent device-connection/driver-installation evidence
(first-plug timestamps, hardware IDs, driver match results, install
success/failure) that survives even when Prefetch/Amcache don't cover
the same event, and is never deleted/rotated by Windows itself. A
DELIBERATELY SEPARATE module from usb_devices_parser.py (a design
question resolved earlier in this project's development): the access
pattern (one large append-only text file vs. registry key enumeration)
and existing precedent (pca_parser.py/powershell_history_parser.py are
already standalone text-log parsers in this same misc_files/ package)
both point the same direction, and correlating this log's device
entries against the registry's USBSTOR/MountedDevices records is a
detection-tier cross-reference, not something to do here.

FORMAT: Microsoft's SetupAPI Text Logs pages (format-of-a-text-log-header,
-section-header, -section-body, -section-footer) describe the grammar, but
real setupapi.dev.log files (Windows 7-11) differ from their examples;
Plaso's text_plugins/setupapi.py matches the real files and was followed
where they differ:
  >>>  [section_title - instance_identifier]
  >>>  Section start yyyy/mm/dd hh:mm:ss.sss      (spec: ">>>  <ts>: Section start")
  <<<  Section end yyyy/mm/dd hh:mm:ss.sss       (spec: "<<<  [<ts>: Section end]")
  <<<  [Exit status: SUCCESS]                    (spec: "<<<  [Exit Status(0x...)]")
Both forms are accepted. Exit status is kept as written (SUCCESS,
FAILURE(0xe000020b), SUCCESS (REBOOT_REQUIRED)), with any hex code in
exit_code. Entry prefixes are five characters ("!!!  ", "!    ", "     ",
and "   . " outside a section),
categories any 2-3 letters (idb, cmd, utl are not in Microsoft's table),
indent_spaces the spaces between the category and the message (the
spec's indentation field, five per unit). "[Boot Session: <ts>]" lines
are setupapi:boot_session records. Times are local; no zone is added, so
they stay in data (start_time, end_time, boot_time, each entry's
timestamp) and every record's envelope timestamp is null.

ENCODING: Microsoft's spec states these are ANSI plain text; decoded as cp1252.

SCOPE: every section (not just device installs) is parsed generically
-- filtering to "USB only" or "device install only" would itself be an
interpretive narrowing this project's extraction/detection split
argues against; the analyst can filter the JSONL by section_title
downstream. setupapi.app.log (the application-installation sibling
log, Microsoft's own docs confirm it shares the exact same section
grammar) and the legacy pre-Vista setupapi.log/setupapi.setup.log
(genuinely different, older format) are both explicitly NOT covered
here -- deliberately deferred, not silently dropped.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from pathlib import Path
from typing import Optional

log = logging.getLogger("setupapi_log_parser")
SOURCE_TOOL = "setupapi_log_parser.py (verified against Microsoft's real SetupAPI Text Logs spec)"

_TIMESTAMP_PATTERN = r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{3}"

# Real logs (Windows 7-11, and Plaso's text_plugins/setupapi.py) write
# ">>>  Section start <ts>", "<<<  Section end <ts>" and
# "<<<  [Exit status: SUCCESS|FAILURE(0x...)|...]"; Microsoft's spec pages
# show ">>>  <ts>: Section start", "<<<  [<ts>: Section end]" and
# "<<<  [Exit Status(0x...)]". Both are accepted.
_SECTION_START_RE = re.compile(r"^>>>\s+\[(.+)\]\s*$")
_SECTION_TIMESTAMP_RE = re.compile(
    rf"^>>>\s+(?:Section start\s+({_TIMESTAMP_PATTERN})|({_TIMESTAMP_PATTERN}):\s*Section start)\s*$")
_SECTION_END_TIME_RE = re.compile(
    rf"^<<<\s+(?:Section end\s+({_TIMESTAMP_PATTERN})|\[({_TIMESTAMP_PATTERN}):\s*Section end\])\s*$")
_SECTION_EXIT_RE = re.compile(r"^<<<\s+\[Exit(?:\s+status:\s*(.*?)|\s*Status\((0x[0-9A-Fa-f]{8})\))?\]\s*$")
_EXIT_CODE_RE = re.compile(r"0x[0-9A-Fa-f]{8}")
_BOOT_SESSION_RE = re.compile(rf"^\[Boot Session:\s*({_TIMESTAMP_PATTERN})\]\s*$")

_BODY_TIMESTAMP_RE = re.compile(rf"^({_TIMESTAMP_PATTERN}):\s*")
# Microsoft's event_category table is incomplete on real logs (idb, cmd,
# utl, ...); any 2-3 letter category is accepted, as Plaso does.
_CATEGORY_RE = re.compile(r"^(\.\.\.|[A-Za-z]{2,3}|ui ):\s?")


def _read_text(path: Path) -> Optional[str]:
    try:
        with path.open("rb") as fh:
            raw = fh.read()
    except OSError as exc:
        log.warning("Could not read %s: %s", path, exc)
        return None
    return raw.decode("cp1252", errors="replace")


def _normalize_timestamp(raw: Optional[str]) -> Optional[str]:
    """'2005/02/13 22:06:20.000' -> '2005-02-13T22:06:20.000'. No 'Z'
    suffix -- the source file carries no timezone information (this is
    system local time, a real, known caveat for this artifact, not
    something to paper over by inventing a UTC label)."""
    if not raw:
        return None
    m = re.match(r"^(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})\.(\d{3})$", raw)
    if not m:
        return raw
    y, mo, d, h, mi, s, ms = m.groups()
    return f"{y}-{mo}-{d}T{h}:{mi}:{s}.{ms}"


def _parse_body_line(raw_line: str) -> dict:
    """entry_prefix (severity) -> optional time_stamp -> optional
    event_category -> indentation -> message. See module docstring for
    the disclosed imprecision in how "indentation" is reported."""
    # Real entry prefixes are five characters: "!!!  ", "!    ", "     "
    # (Plaso); the spec's "!!! "/"! "/" " are their first characters.
    if raw_line.startswith("!!!"):
        severity = "error"
        rest = raw_line[3:]
    elif raw_line.startswith("!"):
        severity = "warning"
        rest = raw_line[1:]
    else:
        severity = "info"
        rest = raw_line
    rest = rest.lstrip(" ")
    if rest.startswith(". "):  # "   . ": information entry outside a section
        rest = rest[2:]

    timestamp = None
    ts_match = _BODY_TIMESTAMP_RE.match(rest)
    if ts_match:
        timestamp = ts_match.group(1)
        rest = rest[ts_match.end():]

    category = None
    cat_match = _CATEGORY_RE.match(rest)
    if cat_match:
        category = cat_match.group(1).strip()
        rest = rest[cat_match.end():]
    message = rest.lstrip(" ")
    leading_spaces = len(rest) - len(message)

    return {
        "severity": severity,
        "timestamp": _normalize_timestamp(timestamp),
        "category": category,
        "indent_spaces": leading_spaces,
        "message": message.rstrip("\r"),
    }


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict) -> dict:
    # Every time in this log is local with no zone, so it stays in data and
    # never becomes the record's timestamp (docs/REFERENCE.md, "A record's shape").
    return {
        "timestamp": None,
        "timestamp_desc": None,
        "kind": "config" if artifact_type == "setupapi:log_header" else "event",
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": user,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": data,
    }


def _parse_log_header(lines: list[str], i: int) -> tuple[dict, int]:
    """Verified against Microsoft's real 'Format of a Text Log Header':
    '[Device Install Log]' followed by '    Key = Value' lines, ending
    at '[BeginLog]'. Returns (header_dict, next_line_index)."""
    header: dict = {}
    if i >= len(lines) or lines[i].strip() != "[Device Install Log]":
        return header, i
    i += 1
    while i < len(lines) and lines[i].strip() != "[BeginLog]":
        line = lines[i].strip()
        if "=" in line:
            key, _, value = line.partition("=")
            header[key.strip()] = value.strip()
        i += 1
    if i < len(lines) and lines[i].strip() == "[BeginLog]":
        i += 1
    return header, i


def _parse_section(lines: list[str], i: int) -> tuple[dict, int]:
    """i points at the '>>>  [title - instance_id]' line, already
    confirmed to be followed by a real 'Section start' line. Returns
    (section_dict, next_line_index)."""
    title_full = _SECTION_START_RE.match(lines[i]).group(1)
    title, _, instance_id = title_full.partition(" - ")
    start_match = _SECTION_TIMESTAMP_RE.match(lines[i + 1])
    start_ts = start_match.group(1) or start_match.group(2)
    i += 2

    body: list[dict] = []
    end_ts = None
    exit_status = None
    while i < len(lines):
        end_match = _SECTION_END_TIME_RE.match(lines[i])
        if end_match:
            end_ts = end_match.group(1) or end_match.group(2)
            i += 1
            if i < len(lines):
                exit_match = _SECTION_EXIT_RE.match(lines[i])
                if exit_match:
                    exit_status = (exit_match.group(1) or exit_match.group(2) or "").strip() or None
                    i += 1
            break
        if lines[i].strip():
            body.append(_parse_body_line(lines[i]))
        i += 1

    error_count = sum(1 for b in body if b["severity"] == "error")
    warning_count = sum(1 for b in body if b["severity"] == "warning")

    section = {
        "section_title": title.strip(),
        "instance_identifier": instance_id.strip() or None,
        "start_time": _normalize_timestamp(start_ts),
        "end_time": _normalize_timestamp(end_ts),
        "exit_status": exit_status,
        "exit_code": (lambda m: m.group(0) if m else None)(_EXIT_CODE_RE.search(exit_status or "")),
        "error_count": error_count,
        "warning_count": warning_count,
        "body": body,
    }
    return section, i


def parse_log(
    log_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses setupapi.dev.log. Never raises -- a missing/unreadable
    file returns ([], stats) with stats['ok'] = False."""
    stats = {"ok": False, "section_records": 0, "boot_session_records": 0, "freestanding_entry_records": 0, "header_records": 0}
    text = _read_text(log_path)
    if text is None:
        return [], stats

    lines = text.splitlines()
    source_path = (evidence_paths or {}).get(str(log_path), str(log_path))
    records: list[dict] = []

    header, i = _parse_log_header(lines, 0)
    if header:
        records.append(_record("setupapi:log_header", computer_name, user, source_path, header))
        stats["header_records"] = 1

    while i < len(lines):
        line = lines[i]
        start_match = _SECTION_START_RE.match(line)
        if start_match and i + 1 < len(lines) and _SECTION_TIMESTAMP_RE.match(lines[i + 1]):
            section, i = _parse_section(lines, i)
            records.append(_record(
                "setupapi:section", computer_name, user, source_path, section,
            ))
            stats["section_records"] += 1
            continue

        boot_match = _BOOT_SESSION_RE.match(line)
        if boot_match:
            boot_time = _normalize_timestamp(boot_match.group(1))
            records.append(_record(
                "setupapi:boot_session", computer_name, user, source_path, {"boot_time": boot_time},
            ))
            stats["boot_session_records"] += 1
            i += 1
            continue

        if line.strip():
            entry = _parse_body_line(line)
            records.append(_record(
                "setupapi:freestanding_entry", computer_name, user, source_path, entry,
            ))
            stats["freestanding_entry_records"] += 1
        i += 1

    stats["ok"] = True
    return records, stats


def run(
    setupapi_dev_log: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature."""
    if setupapi_dev_log is None or not setupapi_dev_log.exists():
        return [], {"ok": False}
    return parse_log(setupapi_dev_log, computer_name=computer_name, user=user, evidence_paths=evidence_paths)


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse the SetupAPI device installation text log (setupapi.dev.log).")
    parser.add_argument("setupapi_dev_log", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.setupapi_dev_log, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("setupapi.dev.log could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()
