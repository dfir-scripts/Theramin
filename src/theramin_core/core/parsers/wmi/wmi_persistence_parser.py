#!/usr/bin/env python3
r"""
wmi_persistence_parser.py -- WMI event subscriptions (T1546.003) carved from the WMI repository's OBJECTS.DATA.

run(): __FilterToConsumerBinding records, each with its consumer/filter
details. run_standalone_subscriptions(): __EventConsumer/__EventFilter
objects no binding references (wmi_event_subscriptions_parser.py calls
it). The CLI runs both, or bindings only with --bindings-only.

Keyword/regex search over the whole file (live and unallocated), not a
CIM repository parser, so deleted registrations can be found too.

Runs as a standalone script, installed as th_wmi_persistence_parser.py.

Credits:
  - Adapted from PyWMIPersistenceFinder.py, David Pany (Mandiant/FireEye,
    2017; davidpany/WMI_Forensics, via the dfir-scripts/WMI_Forensics
    Python 3 port). The regex patterns, the binding-then-details approach
    and the known-common binding names are kept as in the original.

Usage:
    wmi_persistence_parser.py OBJECTS.DATA -o out.jsonl [--bindings-only] [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import string
import sys
from pathlib import Path
from typing import Optional

log = logging.getLogger("wmi_persistence_parser")
SOURCE_TOOL = "wmi_persistence_parser.py (adapted from PyWMIPersistenceFinder.py, David Pany/Mandiant)"
UNBOUND_SOURCE_TOOL = "wmi_persistence_parser.py (reuses the binding search's verified extraction, unanchored search)"

_PRINTABLE_BYTES = set(string.printable.encode("ascii"))

# Regex patterns from PyWMIPersistenceFinder.py.
_EVENT_CONSUMER_RE = re.compile(rb"([\w\\]*EventConsumer\.Name=\")([\w\s]*)(\")")
_EVENT_FILTER_RE = re.compile(rb"(_EventFilter\.Name=\")([\w\s]*)(\")")
_COMMANDLINE_CONSUMER_TEMPLATE = (
    rb"(CommandLineEventConsumer)(\x00\x00)(.*?)(\x00)(.*?)%s(\x00\x00)?([^\x00]*)?"
)
_GENERIC_CONSUMER_TEMPLATE = rb"(\w*EventConsumer)(.*?)%s(\x00\x00)([^\x00]*)(\x00\x00)([^\x00]*)"
_FILTER_TEMPLATE = rb"%s(\x00\x00)([^\x00]*)(\x00\x00)"

# From PyWMIPersistenceFinder.py: bindings that ship with Windows/common software.
_KNOWN_COMMON_BINDINGS = {
    (b"BVTConsumer", b"BVTFilter"),
    (b"SCM Event Log Consumer", b"SCM Event Log Filter"),
}

_CONTEXT_WINDOW = 1500


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace") if raw else ""


def _clean_printable(raw: bytes) -> str:
    return "".join(chr(b) for b in raw if b in _PRINTABLE_BYTES)


def _find_bindings(content: bytes) -> dict[tuple[bytes, bytes], None]:
    """Every (consumer name, filter name) pair from __FilterToConsumerBinding matches."""
    bindings: dict[tuple[bytes, bytes], None] = {}
    for m in re.finditer(rb"_FilterToConsumerBinding", content):
        start = max(0, m.start() - _CONTEXT_WINDOW)
        end = min(len(content), m.end() + _CONTEXT_WINDOW)
        window = content[start:end]
        try:
            consumer_match = _EVENT_CONSUMER_RE.search(window)
            filter_match = _EVENT_FILTER_RE.search(window)
        except Exception as exc:  # noqa: BLE001
            log.debug("Could not search a binding window: %s", exc)
            continue
        if consumer_match and filter_match:
            bindings[(consumer_match.group(2), filter_match.group(2))] = None
    return bindings


def _find_consumer_details(content: bytes, consumer_name: bytes) -> Optional[dict]:
    """Consumer details: CommandLineEventConsumer fields, else the generic template."""
    for m in re.finditer(re.escape(consumer_name), content):
        start = max(0, m.start() - _CONTEXT_WINDOW)
        end = min(len(content), m.end() + _CONTEXT_WINDOW)
        window = content[start:end]
        if b"EventConsumer" not in window:
            continue
        try:
            if b"CommandLineEventConsumer" in window:
                pattern = re.compile(_COMMANDLINE_CONSUMER_TEMPLATE % re.escape(consumer_name))
                match = pattern.search(window)
                if match:
                    return {
                        "consumer_type": _decode(match.group(1)),
                        "arguments": _clean_printable(match.group(3)),
                        "consumer_name_confirmed": _decode(match.group(6)) if match.group(6) else None,
                        "other": _decode(match.group(7)) if match.group(7) else None,
                    }
            else:
                pattern = re.compile(_GENERIC_CONSUMER_TEMPLATE % re.escape(consumer_name))
                match = pattern.search(window)
                if match:
                    return {
                        "consumer_type": _decode(match.group(1)),
                        "field_1": _decode(match.group(4)),
                        "field_2": _decode(match.group(6)),
                    }
        except Exception as exc:  # noqa: BLE001
            log.debug("Could not parse consumer details for %r: %s", consumer_name, exc)
            continue
    return None


def _find_filter_details(content: bytes, filter_name: bytes) -> Optional[dict]:
    """Filter details: name, query language and WQL query."""
    for m in re.finditer(re.escape(filter_name), content):
        start = max(0, m.start() - _CONTEXT_WINDOW)
        end = min(len(content), m.end() + _CONTEXT_WINDOW)
        window = content[start:end]
        try:
            pattern = re.compile(_FILTER_TEMPLATE % re.escape(filter_name))
            match = pattern.search(window)
            if match:
                return {"filter_query": _decode(match.group(2))}
        except Exception as exc:  # noqa: BLE001
            log.debug("Could not parse filter details for %r: %s", filter_name, exc)
            continue
    return None


def run(
    objects_data_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Binding records from OBJECTS.DATA (a pathlib.Path or a dissect virtual path). Never raises."""
    stats = {"ok": False, "bindings_found": 0}
    try:
        with objects_data_path.open("rb") as fh:
            content = fh.read()
    except OSError as exc:
        log.warning("Could not read %s: %s", objects_data_path, exc)
        return [], stats

    source_path = (evidence_paths or {}).get(str(objects_data_path), str(objects_data_path))

    bindings = _find_bindings(content)
    records: list[dict] = []

    for consumer_name, filter_name in bindings:
        try:
            consumer_details = _find_consumer_details(content, consumer_name)
            filter_details = _find_filter_details(content, filter_name)
            is_common = (consumer_name, filter_name) in _KNOWN_COMMON_BINDINGS

            records.append({
                "timestamp": None,
                "timestamp_desc": None,
                "kind": "config",
                "artifact_type": "wmi:filter_to_consumer_binding",
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": {
                    "consumer_name": _decode(consumer_name),
                    "filter_name": _decode(filter_name),
                    "is_known_common_binding": is_common,
                    "consumer_details": consumer_details,
                    "filter_details": filter_details,
                },
            })
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not build a record for binding %r/%r: %s", consumer_name, filter_name, exc)
            continue

    stats["ok"] = True
    stats["bindings_found"] = len(records)
    return records, stats


def _find_all_names(content: bytes, pattern) -> set[bytes]:
    """Every consumer/filter name matching `pattern` anywhere in the file."""
    return {m.group(2) for m in pattern.finditer(content)}


def run_standalone_subscriptions(
    objects_data_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
    source_tool: str = UNBOUND_SOURCE_TOOL,
) -> tuple[list[dict], dict]:
    """Consumers/filters no binding references. Never raises."""
    stats = {"ok": False, "standalone_consumers_found": 0, "standalone_filters_found": 0}
    try:
        with objects_data_path.open("rb") as fh:
            content = fh.read()
    except OSError as exc:
        log.warning("Could not read %s: %s", objects_data_path, exc)
        return [], stats

    source_path = (evidence_paths or {}).get(str(objects_data_path), str(objects_data_path))

    bindings = _find_bindings(content)
    bound_consumer_names = {consumer_name for consumer_name, _filter_name in bindings}
    bound_filter_names = {filter_name for _consumer_name, filter_name in bindings}

    standalone_consumer_names = _find_all_names(content, _EVENT_CONSUMER_RE) - bound_consumer_names
    standalone_filter_names = _find_all_names(content, _EVENT_FILTER_RE) - bound_filter_names

    records: list[dict] = []

    for consumer_name in sorted(standalone_consumer_names):
        try:
            details = _find_consumer_details(content, consumer_name)
            records.append({
                "timestamp": None,
                "timestamp_desc": None,
                "kind": "config",
                "artifact_type": "wmi:standalone_event_consumer",
                "computer_name": computer_name,
                "user": None,
                "source_tool": source_tool,
                "source_path": source_path,
                "data": {
                    "consumer_name": _decode(consumer_name),
                    "consumer_details": details,
                },
            })
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not build a record for standalone consumer %r: %s", consumer_name, exc)
            continue

    for filter_name in sorted(standalone_filter_names):
        try:
            details = _find_filter_details(content, filter_name)
            records.append({
                "timestamp": None,
                "timestamp_desc": None,
                "kind": "config",
                "artifact_type": "wmi:standalone_event_filter",
                "computer_name": computer_name,
                "user": None,
                "source_tool": source_tool,
                "source_path": source_path,
                "data": {
                    "filter_name": _decode(filter_name),
                    "filter_details": details,
                },
            })
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not build a record for standalone filter %r: %s", filter_name, exc)
            continue

    stats["ok"] = True
    stats["standalone_consumers_found"] = len(standalone_consumer_names)
    stats["standalone_filters_found"] = len(standalone_filter_names)
    return records, stats


def _run_all(
    objects_data_path: Path,
    computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
    bindings_only: bool = False,
) -> tuple[list[dict], dict]:
    """Bindings, then (unless bindings_only) the unbound consumers/filters."""
    records, binding_stats = run(objects_data_path, computer_name=computer_name, evidence_paths=evidence_paths)
    stats = {"bindings": binding_stats}
    if not bindings_only and binding_stats["ok"]:
        standalone_records, standalone_stats = run_standalone_subscriptions(
            objects_data_path, computer_name=computer_name, evidence_paths=evidence_paths,
        )
        records.extend(standalone_records)
        stats["standalone"] = standalone_stats
    return records, stats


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
    import csv

    envelope_fields = ["timestamp", "timestamp_desc", "kind", "artifact_type", "computer_name", "user", "source_tool", "source_path"]
    data_keys: list[str] = []
    seen: set[str] = set()
    for rec in records:
        for key in rec.get("data", {}):
            if key not in seen:
                seen.add(key)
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
    parser = argparse.ArgumentParser(
        description="Extract WMI Event Filter/Consumer/Binding registrations (bound and standalone) from OBJECTS.DATA."
    )
    parser.add_argument("objects_data", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    parser.add_argument(
        "--bindings-only", action="store_true",
        help="Only report __FilterToConsumerBinding records (the original PyWMIPersistenceFinder.py scope).",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = _run_all(args.objects_data, computer_name=args.comp_name, bindings_only=args.bindings_only)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    binding_stats = stats["bindings"]
    problems = []
    if not binding_stats["ok"]:
        problems.append("OBJECTS.DATA could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not binding_stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
