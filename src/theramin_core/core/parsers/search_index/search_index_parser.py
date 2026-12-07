#!/usr/bin/env python3
r"""
search_index_parser.py -- Windows Search index: Windows.edb (ESE, through Win11 23H2) or Windows.db (SQLite, Win11 24H2+).

Records: file, IE/Edge history and activity-history entries, one event
each, timed by the first time present in _TIMES (file: DateModified, else
DateCreated; history: DateVisited, else ItemDate; activity: StartTime).


ESE: table SystemIndex_PropertyStore, column names like
"33-System_ItemUrl". Date/size fields are 8-byte BINARY_DATA decoded by
name (_ESE_U64_FIELDS). Long values are read through the long-value API
and 7-bit decompressed when the column is flagged Compressed.
SQLite: SystemIndex_1_PropertyStore (WorkId, ColumnId, Value) joined to
its _Metadata table; grouped by WorkId. Windows.db and its -wal are
copied to a private temp dir before opening (the -wal can hold rows the
main file lacks; nothing is written beside the evidence).

Two deliberate differences from sidr: SQLite rows are grouped by WorkId
(not row order), and ESE classification matches the stripped property
name instead of fixed numeric tags.

Runs as a standalone script, installed as th_search_index_parser.py.

Credits:
  - Field set, classification and decoding from strozfriedberg/sidr
    (github.com/strozfriedberg/sidr, src/ese.rs and src/sqlite.rs).
  - _decompress_7bit is ported from sidr's ESE library,
    strozfriedberg/ese_parser v0.2.1 (lib/src/parser/decomp.rs).
  - ESE access via pyesedb from libyal's libesedb, Joachim Metz.

Usage:
    search_index_parser.py <Windows.edb | Windows.db | dir> -o out.jsonl [--format jsonl|json|csv] [--csv-output out.csv] [--comp-name NAME]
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

try:
    from theramin_core.core.parsers.walk import walk_files
except ImportError:  # a standalone copy of this file: without the package, Path.rglob as before (an unreadable
    def walk_files(root, keep=None, skipped=None, logger=None):  # folder or file then stops it, as it used to)
        return iter([p for p in sorted(root.rglob("*")) if p.is_file() and (keep is None or keep(p))])

try:
    import pyesedb
except ImportError:
    sys.exit("Missing dependency: pyesedb (already used by webcache.py/srum_parser.py). Install with:\n    pip install libesedb-python --break-system-packages")

log = logging.getLogger("search_index_parser")
SOURCE_TOOL = "search_index_parser.py (verified against strozfriedberg/sidr's real ese.rs/sqlite.rs source)"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _filetime_to_iso(value: Optional[int]) -> Optional[str]:
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _find_guid(s: str, marker: str) -> Optional[str]:
    i = s.find(marker)
    if i == -1:
        return None
    start = i + len(marker)
    j = s.find("}", start)
    if j == -1:
        return None
    return s[start:j + 1]


def _json_safe_data(data):
    if isinstance(data, (bytes, bytearray)):
        return data.hex()
    if isinstance(data, dict):
        return {k: _json_safe_data(v) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [_json_safe_data(v) for v in data]
    return data


# artifact_type -> [(field, timestamp_desc)]: the first present is the record's timestamp,
# in Plaso's wording. The others stay in data (one record per index entry, like the $MFT).
_TIMES = {
    "search_index:file": [("System_DateModified", "Content Modification Time"), ("System_DateCreated", "Creation Time")],
    "search_index:ie_history": [("System_Link_DateVisited", "Last Visited Time"), ("System_ItemDate", "Item Date")],
    "search_index:activity_history": [("System_ActivityHistory_StartTime", "Start Time")],
}


def _record(artifact_type: str, computer_name, source_path: str, data: dict) -> dict:
    timestamp, desc = next(
        ((data[f], d) for f, d in _TIMES[artifact_type] if isinstance(data.get(f), str)), (None, None)
    )
    return {
        "timestamp": timestamp,
        "timestamp_desc": desc,
        "kind": "event",
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": None,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


_ESE_TABLE_NAME = "SystemIndex_PropertyStore"

_ESE_FILE_FIELDS = (
    "System_ItemPathDisplay", "System_DateModified", "System_DateCreated", "System_DateAccessed",
    "System_Size", "System_FileOwner", "System_Search_AutoSummary", "System_Search_GatherTime",
    "System_ItemType", "System_ComputerName",
)
_ESE_IE_FIELDS = (
    "System_DateModified", "System_ItemUrl", "System_Link_TargetUrl", "System_ItemDate",
    "System_Search_GatherTime", "System_Title", "System_Link_DateVisited", "System_ComputerName",
)
_ESE_ACTIVITY_FIELDS = (
    "System_ItemNameDisplay", "System_ItemUrl", "System_ActivityHistory_StartTime",
    "System_ActivityHistory_EndTime", "System_Activity_AppDisplayName", "System_ActivityHistory_AppId",
    "System_Activity_DisplayText", "System_Activity_ContentUri", "System_ComputerName",
)
_ESE_DATE_FIELDS = frozenset({
    "System_DateModified", "System_DateCreated", "System_DateAccessed", "System_Search_GatherTime",
    "System_ItemDate", "System_Link_DateVisited", "System_ActivityHistory_StartTime", "System_ActivityHistory_EndTime",
})
_ESE_U64_FIELDS = _ESE_DATE_FIELDS | {"System_Size"}
_ESE_WANTED_NAMES = frozenset(_ESE_FILE_FIELDS) | frozenset(_ESE_IE_FIELDS) | frozenset(_ESE_ACTIVITY_FIELDS) | {"WorkID"}


def _stripped_name(raw_name: str) -> str:
    i = raw_name.find("-")
    return raw_name[i + 1:] if i != -1 else raw_name


_ESE_CATALOG_TABLE = "MSysObjects"
_ESE_CATALOG_TYPE_TABLE = 1
_ESE_CATALOG_TYPE_COLUMN = 2
_ESE_COLUMN_FLAG_COMPRESSED = 0x1000


def _ese_compressed_column_names(esedb_file, table_name: str) -> set:
    """Columns whose MSysObjects Flags have Compressed (0x1000)."""
    try:
        catalog = esedb_file.get_table_by_name(_ESE_CATALOG_TABLE)
        index = {catalog.get_column(i).get_name(): i for i in range(catalog.get_number_of_columns())}
        rows = [catalog.get_record(i) for i in range(catalog.get_number_of_records())]
        table_objid = None
        for row in rows:
            if (row.get_value_data_as_integer(index["Type"]) == _ESE_CATALOG_TYPE_TABLE
                    and row.get_value_data_as_string(index["Name"]) == table_name):
                table_objid = row.get_value_data_as_integer(index["ObjidTable"])
                break
        if table_objid is None:
            return set()
        return {
            row.get_value_data_as_string(index["Name"])
            for row in rows
            if row.get_value_data_as_integer(index["Type"]) == _ESE_CATALOG_TYPE_COLUMN
            and row.get_value_data_as_integer(index["ObjidTable"]) == table_objid
            and (row.get_value_data_as_integer(index["Flags"]) or 0) & _ESE_COLUMN_FLAG_COMPRESSED
        }
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read column flags from %s: %s", _ESE_CATALOG_TABLE, exc)
        return set()


def _decompress_7bit(data: bytes) -> Optional[bytes]:
    """7-bit ASCII/Unicode decompression (port of ese_parser decomp.rs)."""
    if len(data) < 2:
        return None
    identifier = data[0] >> 3
    if identifier not in (1, 2):
        return None
    total_bits = (len(data) - 2) * 8 + (data[0] & 0x7) + 1
    out = bytearray()
    index, bit = 1, 0
    for _ in range(total_bits // 7):
        if bit <= 1:
            byte = (data[index] >> bit) & 0x7F
        else:
            word = data[index] | (data[index + 1] << 8)
            byte = (word >> bit) & 0x7F
        out.append(byte)
        bit += 7
        if bit >= 8:
            bit %= 8
            index += 1
    if identifier == 2:
        return bytes(b for c in out for b in (c, 0))
    return bytes(out)


def _utf16_lossy(data: bytes) -> str:
    return data[:len(data) - len(data) % 2].decode("utf-16-le", errors="replace")


def _ese_long_text(record, index: int, compressed: bool) -> Optional[str]:
    """Read a long-value column, decompressing if flagged. pyesedb gives None for a column flagged as a long value
    whose long value isn't there (TESTRD-07's Windows.edb, 2026-11-12: it crashed the whole index): no value."""
    long_value = record.get_value_data_as_long_value(index)
    data = long_value.get_data() if long_value is not None else None
    if not data:
        return None
    if compressed:
        decompressed = _decompress_7bit(data)
        if decompressed is not None:
            if data[0] >> 3 == 1:
                return decompressed.decode("ascii", errors="replace")
            return _utf16_lossy(decompressed)
    return _utf16_lossy(data)


def _ese_value_for_column(record, index: int, col_type, compressed: bool = False) -> object:
    try:
        if col_type in (pyesedb.column_types.BINARY_DATA, pyesedb.column_types.LARGE_BINARY_DATA):
            return record.get_value_data(index)
        if col_type in (pyesedb.column_types.TEXT, pyesedb.column_types.LARGE_TEXT):
            if record.is_long_value(index):
                return _ese_long_text(record, index, compressed)
            return record.get_value_data_as_string(index)
        if col_type in (
            pyesedb.column_types.INTEGER_8BIT_UNSIGNED, pyesedb.column_types.INTEGER_16BIT_SIGNED,
            pyesedb.column_types.INTEGER_16BIT_UNSIGNED, pyesedb.column_types.INTEGER_32BIT_SIGNED,
            pyesedb.column_types.INTEGER_32BIT_UNSIGNED, pyesedb.column_types.INTEGER_64BIT_SIGNED,
            pyesedb.column_types.CURRENCY, pyesedb.column_types.DATE_TIME,
        ):
            return record.get_value_data_as_integer(index)
        return record.get_value_data(index)
    except (OSError, OverflowError) as exc:
        log.debug("Could not read column at index %d: %s", index, exc)
        return None


def _ese_extract_fields(values: dict, field_names: tuple) -> dict:
    out = {}
    for name in field_names:
        v = values.get(name)
        if name in _ESE_U64_FIELDS and isinstance(v, (bytes, bytearray)) and len(v) == 8:
            v = int.from_bytes(v, byteorder="little")
        if name in _ESE_DATE_FIELDS and isinstance(v, int):
            out[name] = _filetime_to_iso(v)
        else:
            out[name] = v
    return out


def _is_ese_ie_history(values: dict) -> bool:
    url = values.get("System_ItemUrl")
    if not isinstance(url, str):
        return False
    return url.startswith("iehistory://") or (
        url.startswith("winrt://") and "/LS/Desktop/Microsoft Edge/stable/Default/" in url
    )


def _is_ese_activity_history(values: dict) -> bool:
    return values.get("System_ItemType") == "ActivityHistoryItem"


def _table_names(esedb_file) -> Optional[list[str]]:
    """The ESE file's table names, or None when they can't be listed."""
    try:
        return [esedb_file.get_table(i).get_name() for i in range(esedb_file.get_number_of_tables())]
    except Exception:  # noqa: BLE001
        return None


def parse_edb(
    edb_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse Windows.edb. Never raises."""
    stats = {"ok": False, "file_records": 0, "ie_history_records": 0, "activity_history_records": 0}
    try:
        fh = edb_path.open("rb")
        esedb_file = pyesedb.file()
        esedb_file.open_file_object(fh)
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not open %s: %s: %s", edb_path, type(exc).__name__, exc)
        return [], stats

    records: list[dict] = []
    try:
        try:
            table = esedb_file.get_table_by_name(_ESE_TABLE_NAME)
        except Exception:  # noqa: BLE001
            table = None
        if table is None:
            names = _table_names(esedb_file)
            if names is not None and not any(n.lower().startswith("systemindex") for n in names):
                # no index tables at all: an index that was never built (seen 2026-11-12: a Windows.edb from the
                # install image, 2016, beside a 2020 search folder -- only ESE's own MSysObjects tables). Read, empty.
                stats["ok"], stats["empty_index"] = True, True
                return [], stats
            log.warning("%s: table %r not found", edb_path, _ESE_TABLE_NAME)
            return [], stats

        compressed_names = _ese_compressed_column_names(esedb_file, _ESE_TABLE_NAME)
        num_columns = table.get_number_of_columns()
        wanted_columns = []
        for i in range(num_columns):
            column = table.get_column(i)
            name = column.get_name()
            stripped = _stripped_name(name)
            if stripped in _ESE_WANTED_NAMES:
                wanted_columns.append((i, stripped, column.get_type(), name in compressed_names))

        source_path = (evidence_paths or {}).get(str(edb_path), str(edb_path))
        for row_i in range(table.get_number_of_records()):
            try:
                record = table.get_record(row_i)
            except Exception as exc:  # noqa: BLE001
                log.debug("Could not read row %d: %s", row_i, exc)
                continue

            values = {}
            for index, stripped, col_type, compressed in wanted_columns:
                values[stripped] = _ese_value_for_column(record, index, col_type, compressed)

            work_id = values.get("WorkID")
            matched = False

            if _is_ese_ie_history(values):
                matched = True
                data = _ese_extract_fields(values, _ESE_IE_FIELDS)
                data["WorkID"] = work_id
                records.append(_record("search_index:ie_history", computer_name, source_path, data))
                stats["ie_history_records"] += 1

            if _is_ese_activity_history(values):
                matched = True
                data = _ese_extract_fields(values, _ESE_ACTIVITY_FIELDS)
                data["WorkID"] = work_id
                content_uri = data.get("System_Activity_ContentUri")
                if isinstance(content_uri, str):
                    data["VolumeId"] = _find_guid(content_uri, "VolumeId=")
                    data["ObjectId"] = _find_guid(content_uri, "ObjectId=")
                records.append(_record("search_index:activity_history", computer_name, source_path, data))
                stats["activity_history_records"] += 1

            if not matched:
                data = _ese_extract_fields(values, _ESE_FILE_FIELDS)
                data["WorkID"] = work_id
                records.append(_record("search_index:file", computer_name, source_path, data))
                stats["file_records"] += 1

        stats["ok"] = True
    finally:
        esedb_file.close()
        fh.close()

    return records, stats


_SQLITE_STORAGE_TYPE_STRING = 11
_SQLITE_STORAGE_TYPE_INT_OR_DATE = 12


def _sqlite_decode_value(name: str, storage_type: int, raw: bytes):
    if storage_type == _SQLITE_STORAGE_TYPE_STRING:
        if isinstance(raw, str):
            return raw
        return raw.decode("utf-8", errors="replace")
    if storage_type == _SQLITE_STORAGE_TYPE_INT_OR_DATE:
        try:
            value = int.from_bytes(raw, byteorder="little")
        except (ValueError, OverflowError):
            return None
        if "Date" in name or "Time" in name:
            return _filetime_to_iso(value)
        return value
    return None


def _is_sqlite_internet_record(props: dict) -> bool:
    v = props.get("System_Link_TargetUrl")
    return isinstance(v, str) and v.startswith("http")


def _is_sqlite_activity_history_record(props: dict) -> bool:
    return props.get("System_ItemType") == "ActivityHistoryItem"


def _snapshot_sqlite(db_path: Path, dest_dir: Path) -> Path:
    """Copy Windows.db and its -wal to a temp dir and return the copy's path."""
    copy = dest_dir / "Windows.db"
    with db_path.open("rb") as src, open(copy, "wb") as dst:
        shutil.copyfileobj(src, dst)
    wal = db_path.with_name(db_path.name + "-wal")
    if wal.exists():
        with wal.open("rb") as src, open(dest_dir / "Windows.db-wal", "wb") as dst:
            shutil.copyfileobj(src, dst)
    return copy


def parse_sqlite(
    db_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse Windows.db (with its -wal). Never raises."""
    stats = {"ok": False, "file_records": 0, "ie_history_records": 0, "activity_history_records": 0}
    with tempfile.TemporaryDirectory(prefix="search_index_") as tmp:
        try:
            conn = sqlite3.connect(_snapshot_sqlite(db_path, Path(tmp)))
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not open %s: %s: %s", db_path, type(exc).__name__, exc)
            return [], stats
        return _parse_sqlite_conn(conn, db_path, computer_name, evidence_paths, stats)


def _parse_sqlite_conn(conn, db_path, computer_name, evidence_paths, stats) -> tuple[list[dict], dict]:
    records: list[dict] = []
    try:
        try:
            id_to_prop = {
                row[0]: (row[1], row[2])
                for row in conn.execute("SELECT Id, Name, StorageType FROM SystemIndex_1_PropertyStore_Metadata")
            }
        except sqlite3.Error as exc:
            log.warning("%s: could not read SystemIndex_1_PropertyStore_Metadata: %s", db_path, exc)
            return [], stats

        if not id_to_prop:
            log.warning("%s: SystemIndex_1_PropertyStore_Metadata was empty", db_path)
            return [], stats

        by_work_id: dict[int, dict] = {}
        try:
            cursor = conn.execute("SELECT WorkId, ColumnId, Value FROM SystemIndex_1_PropertyStore")
            for work_id, column_id, raw_value in cursor:
                prop = id_to_prop.get(column_id)
                if prop is None or raw_value is None:
                    continue
                prop_name, storage_type = prop
                decoded = _sqlite_decode_value(prop_name, storage_type, raw_value)
                if decoded is None:
                    continue
                by_work_id.setdefault(work_id, {})[prop_name.replace(".", "_")] = decoded
        except sqlite3.Error as exc:
            log.warning("%s: could not read SystemIndex_1_PropertyStore: %s", db_path, exc)
            return [], stats

        source_path = (evidence_paths or {}).get(str(db_path), str(db_path))
        for work_id, props in by_work_id.items():
            props = dict(props)
            props["WorkId"] = work_id

            if _is_sqlite_internet_record(props):
                records.append(_record("search_index:ie_history", computer_name, source_path, props))
                stats["ie_history_records"] += 1
            elif _is_sqlite_activity_history_record(props):
                content_uri = props.get("System_Activity_ContentUri")
                if isinstance(content_uri, str):
                    props["VolumeId"] = _find_guid(content_uri, "VolumeId=")
                    props["ObjectId"] = _find_guid(content_uri, "ObjectId=")
                records.append(_record("search_index:activity_history", computer_name, source_path, props))
                stats["activity_history_records"] += 1
            else:
                records.append(_record("search_index:file", computer_name, source_path, props))
                stats["file_records"] += 1

        stats["ok"] = True
    finally:
        conn.close()

    return records, stats


def run(
    edb_path: Optional[Path], db_path: Optional[Path] = None, computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse whichever of Windows.edb / Windows.db is given."""
    all_records: list[dict] = []
    total_stats: dict = {"ok": False}

    if edb_path is not None:
        records, stats = parse_edb(edb_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            for k, v in stats.items():
                if k != "ok":
                    total_stats[k] = total_stats.get(k, 0) + v

    if db_path is not None:
        records, stats = parse_sqlite(db_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            for k, v in stats.items():
                if k != "ok":
                    total_stats[k] = total_stats.get(k, 0) + v

    return all_records, total_stats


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


def _find_indexes(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    # past a folder or file a damaged image can't give (walk_files: logged, the rest searched)
    return list(walk_files(path, lambda p: p.name.lower() in ("windows.edb", "windows.db")))


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract the Windows Search index (Windows.edb / Windows.db).")
    parser.add_argument("path", type=Path, help="Windows.edb, Windows.db, or a directory to search for them")
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--csv-output", type=Path, default=None,
                        help="Also write CSV to this path from the same parse.")
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)

    found = _find_indexes(args.path)
    if not found:
        log.warning("No Windows.edb or Windows.db found under %s", args.path)
        sys.exit(1)

    all_records: list[dict] = []
    problems = []
    ok = False
    for index_path in found:
        if index_path.suffix.lower() == ".db":
            records, stats = run(None, index_path, computer_name=args.comp_name)
        else:
            records, stats = run(index_path, None, computer_name=args.comp_name)
        all_records.extend(records)
        ok = ok or stats["ok"]
        if not stats["ok"]:
            problems.append(f"{index_path} could not be parsed")

    out = open(args.output, "w", newline="" if args.format == "csv" else None) if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](all_records, out)
    finally:
        if args.output:
            out.close()
    if args.csv_output:
        with open(args.csv_output, "w", newline="") as csv_out:
            _write_csv(all_records, csv_out)

    _summarize(len(all_records), problems, args.output or "stdout", args.csv_output)
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
