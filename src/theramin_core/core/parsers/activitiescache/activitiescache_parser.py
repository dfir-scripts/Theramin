#!/usr/bin/env python3
r"""
activitiescache_parser.py -- ActivitiesCache.db (Windows Timeline / Activity History).

One activitiescache:activity event per Activity row, at its StartTime
(Plaso: Start Time), plus an activitiescache:activity_event for its
EndTime and LastModifiedTime. All three are Unix epoch seconds. Payload is
kept as parsed JSON (or the raw string).

Runs as a standalone script, installed as th_activitiescache_parser.py.

Credits:
  - Table/column names and queries from Plaso's windows_timeline.py
    plugin (log2timeline/plaso), including taking package_name from the
    Platform = "packageid" row of Activity_PackageId.
  - Unix-epoch timestamps per kacos2000/WindowsTimeline's queries.

The database and its -wal are copied to a private temp dir, opened there
and backed up into memory, so rows still only in the WAL are read and
nothing is written beside the evidence.

Usage:
    activitiescache_parser.py <dir containing ActivitiesCache.db> -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

try:
    from theramin_core.core.parsers.walk import walk_files
except ImportError:  # a standalone copy of this file: without the package, Path.rglob as before (an unreadable
    def walk_files(root, keep=None, skipped=None, logger=None):  # folder or file then stops it, as it used to)
        return iter([p for p in sorted(root.rglob("*")) if p.is_file() and (keep is None or keep(p))])

log = logging.getLogger("activitiescache_parser")
SOURCE_TOOL = "activitiescache_parser.py (stdlib sqlite3, verified against Plaso windows_timeline.py)"

_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_USER_PATH_RE = re.compile(r"[Uu]sers[\\/]+([^\\/]+)[\\/]")


def _unix_time_to_iso(value) -> Optional[str]:
    # 0 is "not set": Windows leaves EndTime 0 for an activity it never closed (13 of 46 rows on two real
    # databases), which read as 1970-01-01 and put an "end" event there
    if value is None or value == 0:
        return None
    try:
        return (_UNIX_EPOCH + timedelta(seconds=float(value))).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def _extract_user(path: str) -> Optional[str]:
    match = _USER_PATH_RE.search(path)
    return match.group(1) if match else None


def _open_in_memory(db_path: Path) -> Optional[sqlite3.Connection]:
    """Copy the db and its -wal to a temp dir, open it there, back it up into memory."""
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


def _json_safe_data(value):
    """Recursively turn bytes into hex so the record is JSON-serializable."""
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    if isinstance(value, dict):
        return {k: _json_safe_data(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_safe_data(v) for v in value]
    return value


def parse_file(
    db_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse one ActivitiesCache.db. Never raises; stats["ok"] is False on failure."""
    stats = {"ok": False, "activity_records": 0}
    source_path = (evidence_paths or {}).get(str(db_path), str(db_path))
    user = _extract_user(source_path)

    conn = _open_in_memory(db_path)
    if conn is None:
        return [], stats

    records: list[dict] = []
    try:
        activity_cols = _table_columns(conn, "Activity")
        if not activity_cols:
            return [], stats

        wanted = {"Id", "AppId", "ActivityType", "ActivityStatus", "Payload",
                  "StartTime", "EndTime", "LastModifiedTime"}
        select_cols = [c for c in wanted if c in activity_cols]
        if "Id" not in select_cols:
            return [], stats

        package_cols = _table_columns(conn, "Activity_PackageId")
        packages_by_activity: dict = {}
        if {"ActivityId", "Platform", "PackageName"} <= package_cols:
            for prow in conn.execute(
                "SELECT ActivityId, Platform, PackageName FROM Activity_PackageId"
            ):
                packages_by_activity.setdefault(prow["ActivityId"], []).append(
                    {"platform": prow["Platform"], "package_name": prow["PackageName"]}
                )

        for row in conn.execute(f"SELECT {', '.join(select_cols)} FROM Activity"):
            row_dict = dict(row)
            package_ids = packages_by_activity.get(row_dict.get("Id"), [])
            row_dict["PackageName"] = next(
                (p["package_name"] for p in package_ids if p["platform"] == "packageid"), None
            )
            payload_raw = row_dict.get("Payload")
            payload_parsed = None
            if payload_raw:
                try:
                    payload_text = payload_raw.decode("utf-8", errors="replace") if isinstance(payload_raw, bytes) else payload_raw
                    payload_parsed = json.loads(payload_text)
                except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
                    payload_parsed = payload_text if isinstance(payload_raw, (str, bytes)) else None

            start_time = _unix_time_to_iso(row_dict.get("StartTime"))
            records.append({
                "timestamp": start_time,
                "timestamp_desc": "Start Time" if start_time else None,
                "kind": "event",
                "artifact_type": "activitiescache:activity",
                "computer_name": computer_name,
                "user": user,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": _json_safe_data({
                    "activity_id": row_dict.get("Id"),
                    "app_id": row_dict.get("AppId"),
                    "package_name": row_dict.get("PackageName"),
                    "package_ids": package_ids,
                    "activity_type": row_dict.get("ActivityType"),
                    "activity_status": row_dict.get("ActivityStatus"),
                    "start_time": start_time,
                    "end_time": _unix_time_to_iso(row_dict.get("EndTime")),
                    "last_modified_time": _unix_time_to_iso(row_dict.get("LastModifiedTime")),
                    "payload": payload_parsed,
                }),
            })
            activity = records[-1]
            for event, field, desc in (("end", "end_time", "End Time"),
                                       ("last_modified", "last_modified_time", "Content Modification Time")):
                if activity["data"][field]:
                    records.append({
                        "timestamp": activity["data"][field],
                        "timestamp_desc": desc,
                        "kind": "event",
                        "artifact_type": "activitiescache:activity_event",
                        "computer_name": computer_name,
                        "user": user,
                        "source_tool": SOURCE_TOOL,
                        "source_path": source_path,
                        "data": {
                            "event": event,
                            "activity_id": activity["data"]["activity_id"],
                            "app_id": activity["data"]["app_id"],
                            "package_name": activity["data"]["package_name"],
                        },
                    })
    except sqlite3.Error as exc:
        log.warning("Could not query Activity table in %s: %s", source_path, exc)
    finally:
        conn.close()

    stats["activity_records"] = sum(r["artifact_type"] == "activitiescache:activity" for r in records)
    stats["ok"] = True
    return records, stats


def run(
    target: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse every ActivitiesCache.db under `target` (a pathlib.Path or a dissect virtual path)."""
    stats = {"files_found": 0, "files_parsed": 0, "files_failed": 0, "activity_records": 0}
    all_records: list[dict] = []

    # past a folder or file a damaged image can't give (walk_files: logged, the rest parsed)
    candidates = list(walk_files(target, lambda p: p.name == "ActivitiesCache.db", logger=log))
    for db_path in sorted(candidates, key=str):
        stats["files_found"] += 1
        records, file_stats = parse_file(db_path, computer_name=computer_name, evidence_paths=evidence_paths)
        if file_stats["ok"]:
            stats["files_parsed"] += 1
            stats["activity_records"] += file_stats["activity_records"]
            all_records.extend(records)
        else:
            stats["files_failed"] += 1

    return all_records, stats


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
    parser = argparse.ArgumentParser(description="Parse ActivitiesCache.db (Windows Timeline).")
    parser.add_argument("target", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.target, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if stats["files_failed"]:
        problems.append(f"{stats['files_failed']} of {stats['files_found']} file(s) could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if stats["files_failed"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
