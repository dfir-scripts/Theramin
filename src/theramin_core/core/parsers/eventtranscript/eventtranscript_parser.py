#!/usr/bin/env python3
r"""
eventtranscript_parser.py
============================
Parses EventTranscript.db -- ProgramData\Microsoft\Diagnosis\
EventTranscript\EventTranscript.db, Windows 10 1709+. This is the
Windows diagnostic/telemetry event store (the "Connected User
Experiences and Telemetry"/UTC pipeline's own local record) -- a
single, machine-wide (not per-user) database logging what Microsoft's
own telemetry client observed: installed application inventory, app
usage/interactivity summaries, and a broad range of other named
diagnostic events, each carrying its own event-specific JSON payload.
Real forensic value distinct from anything else in this project:
independent evidence of application install/usage history generated
by the OS's own telemetry pipeline, not by the application or a
user-facing log.

VERIFICATION: table name, every column, and the payload's JSON
structure are taken directly from Plaso's real, current
sqlite_plugins/windows_eventtranscript.py (log2timeline/plaso), read
directly -- not guessed, not from a secondary write-up. This resolved
a real point worth stating plainly: the column "compressed_payload_size"
reads like it implies the payload itself needs decompressing, but
Plaso's actual parsing code does exactly one thing to the payload
column -- json.loads() -- no decompression anywhere. That column name
describes the size of the *original telemetry event* before local
storage, not an encoding of the `payload` TEXT column itself. Cross-
checked against AndrewRathbun's EventTranscript.db-Research repo,
which independently confirms the same root-level payload keys
(ver/name/time/iKey/ext/data) Plaso's code reads a subset of.

SCOPE, DELIBERATELY BROADER THAN PLASO'S OWN CURRENT PARSER: Plaso's
plugin (as read) only picks apart payload["data"] for exactly two
named event types (Microsoft.Windows.Inventory.Core.
InventoryApplicationAdd, Win32kTraceLogging.AppInteractivitySummary)
and leaves an explicit TODO for the rest -- an intentionally partial
implementation on Plaso's side, not evidence the other event types'
payloads are unstructured or low-value. Since the payload's root-level
shape (ver/name/time/iKey/ext/data) is itself confirmed stable across
event types, this parser surfaces the WHOLE decoded payload verbatim
for every row rather than special-casing two event names -- matching
this project's own extraction-tier stance (raw facts, not selective
interpretation) rather than under-reporting to match Plaso's current
partial coverage.

ARCHITECTURE: SQLite (not ESE) -- reuses this project's own confirmed-
working in-memory-deserialize pattern from chrome_parser.py/
activitiescache_parser.py (stdlib sqlite3.deserialize(), no real file
touched, works against a dissect virtual path the same as a real one),
not the file:-URI approach. Schema-tolerant column selection (by name,
checked against PRAGMA table_info first) rather than SELECT *, same
reasoning as activitiescache_parser.py -- payload can be large.

TIMESTAMP: `timestamp` is a standard Windows FILETIME (100ns intervals
since 1601), confirmed via Plaso's own _GeFiletimeRowValue() call --
unlike ActivitiesCache.db (Unix epoch) and SRUM (OLE Automation Date),
this one matches the FILETIME convention used almost everywhere else
in this project.
"""
from __future__ import annotations

import argparse
import json
import logging
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("eventtranscript_parser")
SOURCE_TOOL = "eventtranscript_parser.py (stdlib sqlite3, verified against Plaso windows_eventtranscript.py)"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

_WANTED_COLUMNS = [
    "sid", "timestamp", "payload", "full_event_name", "full_event_name_hash",
    "event_keywords", "is_core", "provider_group_id", "logging_binary_name",
    "friendly_logging_binary_name", "compressed_payload_size", "producer_id",
    "extra1", "extra2", "extra3",
]


def _filetime_to_iso(value) -> Optional[str]:
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=int(value) / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def _json_safe_data(data):
    """Recursively converts any raw bytes/bytearray to a hex string --
    SQLite's dynamic typing means a column declared TEXT can still hold
    a stored BLOB value, which sqlite3 hands back as raw bytes. Same
    fix, same reasoning, as the one already applied across every
    registry parser and search_index_parser.py in this project."""
    if isinstance(data, (bytes, bytearray)):
        return data.hex()
    if isinstance(data, dict):
        return {k: _json_safe_data(v) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [_json_safe_data(v) for v in data]
    return data


def _open_in_memory(db_path: Path) -> Optional[sqlite3.Connection]:
    """Loads the database into a pure in-memory connection. Works for a
    real Path or a dissect virtual path -- both are read via .open("rb").

    The -wal file is part of the database: rows committed since the last
    checkpoint exist only there. So the file and its -wal are copied into
    a private temp directory, opened there with SQLite (which applies the
    WAL), copied into memory with the backup API, and the temp copy
    deleted; nothing is written beside the evidence. This replaces an
    earlier sqlite3.deserialize() of the main file's bytes alone, which
    ignored the -wal -- on real ActivitiesCache.db files sharing this
    pattern, that lost 13 of 14 and 30 of 30 activities (see
    activitiescache_parser.py's _open_in_memory). No real sample of this
    artifact with a non-empty -wal was available to measure here."""
    try:
        with tempfile.TemporaryDirectory(prefix="sqlite_snapshot_") as tmp:
            copy = Path(tmp) / db_path.name
            with db_path.open("rb") as src, open(copy, "wb") as dst:
                shutil.copyfileobj(src, dst)
            wal = db_path.with_name(db_path.name + "-wal")
            if wal.exists():
                with wal.open("rb") as src, open(Path(tmp) / (db_path.name + "-wal"), "wb") as dst:
                    shutil.copyfileobj(src, dst)
            disk = sqlite3.connect(copy)
            try:
                conn = sqlite3.connect(":memory:")
                disk.backup(conn)
            finally:
                disk.close()
    except (OSError, sqlite3.Error) as exc:
        log.warning("Could not load %s as a SQLite database: %s", db_path, exc)
        return None
    conn.row_factory = sqlite3.Row
    return conn


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


def _parse_payload(raw) -> tuple[object, bool]:
    """Returns (decoded_payload, was_valid_json). Kept as a raw string
    (not dropped) when it isn't valid JSON, matching activitiescache_
    parser.py's same reasoning -- one malformed row shouldn't lose the
    row's other real column data."""
    if raw is None:
        return None, False
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    try:
        return json.loads(text), True
    except (json.JSONDecodeError, TypeError):
        return text, False


def parse_file(
    db_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses a single EventTranscript.db. Never raises -- a missing/
    corrupted file or a database that isn't events_persisted-shaped
    returns ([], stats) with stats['ok'] = False."""
    stats = {"ok": False, "event_records": 0, "malformed_payload_records": 0}
    source_path = (evidence_paths or {}).get(str(db_path), str(db_path))

    conn = _open_in_memory(db_path)
    if conn is None:
        return [], stats

    records: list[dict] = []
    try:
        table_cols = _table_columns(conn, "events_persisted")
        if "timestamp" not in table_cols or "payload" not in table_cols:
            return [], stats  # not an events_persisted-shaped database

        select_cols = [c for c in _WANTED_COLUMNS if c in table_cols]
        query = f"SELECT {', '.join(select_cols)} FROM events_persisted"

        for row in conn.execute(query):
            row_dict = dict(row)
            timestamp = _filetime_to_iso(row_dict.get("timestamp"))
            payload, payload_valid = _parse_payload(row_dict.get("payload"))
            if not payload_valid:
                stats["malformed_payload_records"] += 1

            records.append({
                "timestamp": timestamp,
                "timestamp_desc": "Recorded Time" if timestamp else None,
                "kind": "event",
                "artifact_type": "eventtranscript:event",
                "computer_name": computer_name,
                "user": row_dict.get("sid") or None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": _json_safe_data({
                    "full_event_name": row_dict.get("full_event_name"),
                    "full_event_name_hash": row_dict.get("full_event_name_hash"),
                    "event_keywords": row_dict.get("event_keywords"),
                    "is_core": row_dict.get("is_core"),
                    "provider_group_id": row_dict.get("provider_group_id"),
                    "logging_binary_name": row_dict.get("logging_binary_name"),
                    "friendly_logging_binary_name": row_dict.get("friendly_logging_binary_name"),
                    "compressed_payload_size": row_dict.get("compressed_payload_size"),
                    "producer_id": row_dict.get("producer_id"),
                    "extra1": row_dict.get("extra1"),
                    "extra2": row_dict.get("extra2"),
                    "extra3": row_dict.get("extra3"),
                    "payload": payload,
                    "payload_is_valid_json": payload_valid,
                }),
            })
            stats["event_records"] += 1

        stats["ok"] = True
    finally:
        conn.close()

    return records, stats


def run(
    eventtranscript_db: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature."""
    if eventtranscript_db is None:
        return [], {"ok": False}
    return parse_file(eventtranscript_db, computer_name=computer_name, evidence_paths=evidence_paths)


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse Windows diagnostic telemetry data (EventTranscript.db).")
    parser.add_argument("eventtranscript_db", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.eventtranscript_db, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("EventTranscript.db could not be parsed")
    if stats["malformed_payload_records"]:
        problems.append(f"{stats['malformed_payload_records']} record(s) had a malformed payload")
    _summarize(len(records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()
