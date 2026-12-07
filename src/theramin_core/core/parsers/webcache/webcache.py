#!/usr/bin/env python3
r"""
webcache.py -- Internet Explorer / legacy (EdgeHTML) Edge WebCacheV01.dat parser.

Runs as a standalone script, installed as th_webcache_parser.py.

Credits:
  - Schema knowledge (container names, column meanings, timestamp and
    cookie handling, header formatting) is ported from Plaso's
    msie_webcache.py plugin, github.com/log2timeline/plaso (Apache 2.0).
  - ESE access via pyesedb from libyal's libesedb, Joachim Metz
    (pip install libesedb-python).

Usage:
    webcache.py WebCacheV01.dat -o out.jsonl
    webcache.py /path/to/dir --format csv -o out.csv   # recurses for WebCacheV*.dat

Output artifact types:
  webcache:containers  one per Containers table row (config)
  webcache:container   one per Container_N row (History, Content, ...)
  webcache:cookie      one per CookieEntryEx_N row
  webcache:leak_file   one per LeakFiles row
  webcache:partitions  one per Partitions/PartitionsEx row (config)
  webcache:time_event  one per further time of any of the above

Each record's timestamp is its first time present in _TIMES' order, named
with Plaso's msie:webcache wording; every other time present is its own
webcache:time_event. Expiration times are settings, not events, and stay
in data.
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

try:
    from theramin_core.core.parsers.walk import walk_files
except ImportError:  # a standalone copy of this file: without the package, Path.rglob as before (an unreadable
    def walk_files(root, keep=None, skipped=None, logger=None):  # folder or file then stops it, as it used to)
        return iter([p for p in sorted(root.rglob("*")) if p.is_file() and (keep is None or keep(p))])

import pyesedb

log = logging.getLogger("webcache")

SOURCE_TOOL = "webcache.py (pyesedb)"

_USER_PATH_RE = re.compile(r"[Uu]sers[\\/]+([^\\/]+)[\\/]")
_WEBCACHE_NAME_RE = re.compile(r"^webcachev\d+.*\.dat$", re.IGNORECASE)
_COOKIE_TABLE_RE = re.compile(r"^CookieEntryEx_(\d+)$")

# From Plaso's msie_webcache.py.
_SUPPORTED_CONTAINER_NAMES = frozenset([
    "BackgroundTransferApi", "Content", "Cookies", "DOMStore", "History", "iedownload",
])
_IGNORED_CONTAINER_NAMES = frozenset([
    "MicrosoftEdge_DNTException", "MicrosoftEdge_EmieSiteList", "MicrosoftEdge_EmieUserList",
])

# artifact_type -> (kind, [(data field, timestamp_desc), ...]); the first present is the record's timestamp.
_TIMES = {
    "webcache:containers": ("config", [("access_time", "Last Access Time"), ("scavenge_time", "Last Scavenge Time")]),
    "webcache:container": ("event", [
        ("creation_time", "Creation Time"), ("access_time", "Last Access Time"),
        ("modification_time", "Content Modification Time"), ("synchronization_time", "Synchronization Time"),
        ("post_check_time", "Post Check Time"),
    ]),
    "webcache:cookie": ("event", [("modification_time", "Content Modification Time")]),
    "webcache:leak_file": ("event", [("creation_time", "Creation Time")]),
    "webcache:partitions": ("config", [("scavenge_time", "Last Scavenge Time")]),
}
# Copied into each time_event so it can be read on its own.
_EVENT_CONTEXT_FIELDS = (
    "container_identifier", "container_name", "name", "directory", "entry_identifier", "url",
    "cached_filename", "cookie_name", "request_domain", "table_identifier", "partition_identifier",
    "leak_identifier",
)

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_FILETIME_INFINITE = 0x7FFFFFFFFFFFFFFF

_INTEGER_TYPES = (
    pyesedb.column_types.INTEGER_8BIT_UNSIGNED,
    pyesedb.column_types.INTEGER_16BIT_SIGNED,
    pyesedb.column_types.INTEGER_16BIT_UNSIGNED,
    pyesedb.column_types.INTEGER_32BIT_SIGNED,
    pyesedb.column_types.INTEGER_32BIT_UNSIGNED,
    pyesedb.column_types.INTEGER_64BIT_SIGNED,
    pyesedb.column_types.CURRENCY,
    pyesedb.column_types.DATE_TIME,
)
_TEXT_TYPES = (pyesedb.column_types.TEXT, pyesedb.column_types.LARGE_TEXT)


def _extract_user(path: str) -> Optional[str]:
    match = _USER_PATH_RE.search(path)
    return match.group(1) if match else None


def _filetime_to_iso(value: Optional[int]) -> Optional[str]:
    """FILETIME -> ISO-8601 UTC. 0/None -> None; 0x7FFF... -> "Infinite" (as Plaso)."""
    if not value:
        return None
    if value == _FILETIME_INFINITE:
        return "Infinite"
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _get_record_values(table, record_index: int) -> dict:
    """One ESE record -> {column_name: value}."""
    record = table.get_record(record_index)
    values = {}
    for i in range(record.get_number_of_values()):
        column = table.get_column(i)
        name = column.get_name()
        col_type = column.get_type()
        try:
            if col_type in _TEXT_TYPES:
                values[name] = record.get_value_data_as_string(i)
            elif col_type in _INTEGER_TYPES:
                values[name] = record.get_value_data_as_integer(i)
            else:
                values[name] = record.get_value_data(i)
        except (OSError, OverflowError) as exc:
            log.debug("Could not read column %s in record %d: %s", name, record_index, exc)
            values[name] = None
    return values


def _convert_headers(value) -> Optional[str]:
    """Raw CRLF-separated HTTP headers -> "[h1; h2; ...]" (Plaso's _ConvertHeadersValues)."""
    if not value:
        return None
    try:
        text = value.decode("utf-8") if isinstance(value, bytes) else value
    except UnicodeDecodeError:
        return None
    parts = [p.strip() for p in text.split("\r\n") if p.strip()]
    return f"[{'; '.join(parts)}]" if parts else None


def _clean_url(value: Optional[str]) -> Optional[str]:
    """Drop URLs starting with a control character (as Plaso)."""
    if not value:
        return None
    if ord(value[0]) < 0x20 or ord(value[0]) == 0x7F:
        return None
    return value


def _cookie_bytes_to_str(value) -> Optional[str]:
    """Null-padded cookie bytes -> str (Plaso's _CookieHexToAscii)."""
    if not value:
        return None
    try:
        return value.decode("utf-8").rstrip("\x00")
    except UnicodeDecodeError:
        return None


def _hex(value) -> Optional[str]:
    return value.hex() if isinstance(value, (bytes, bytearray)) else None


def _open_table(esedb_file, name: str):
    try:
        return esedb_file.get_table_by_name(name)
    except OSError:
        return None


def _partitions_by_table_id(esedb_file) -> dict:
    """{TableId: PartitionsEx row}."""
    table = _open_table(esedb_file, "PartitionsEx")
    if table is None:
        return {}
    rows = {}
    for i in range(table.get_number_of_records()):
        try:
            values = _get_record_values(table, i)
        except OSError:
            continue
        if values.get("TableId") is not None:
            rows[values["TableId"]] = values
    return rows


def _cookie_tables(esedb_file) -> list:
    """[(N, table)] for every CookieEntryEx_N table, sorted by N."""
    found = []
    for i in range(esedb_file.get_number_of_tables()):
        try:
            table = esedb_file.get_table(i)
        except OSError:
            continue
        match = _COOKIE_TABLE_RE.match(table.get_name() or "")
        if match:
            found.append((int(match.group(1)), table))
    return sorted(found, key=lambda pair: pair[0])


def parse_file(
    dat_path: Path,
    source_macb=None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse one WebCache database. Never raises; stats["ok"] is False on failure.

    `dat_path` may be a pathlib.Path or a dissect virtual path. `source_macb`
    is any object with created/modified/accessed/mft_entry_modified
    attributes (the file's times on the source volume, when a caller has them), or None.
    """
    stats = {"ok": False, "containers_found": 0, "records_parsed": 0}
    user = _extract_user(str(dat_path))
    source_path = (evidence_paths or {}).get(str(dat_path), str(dat_path))

    try:
        fh = dat_path.open("rb")
        esedb_file = pyesedb.file()
        esedb_file.open_file_object(fh)
    except OSError as exc:
        log.warning("Could not open %s: %s", dat_path, exc)
        return [], stats

    records: list[dict] = []

    def envelope(artifact_type: str, data: dict) -> dict:
        # timestamp/timestamp_desc are set by _apply_times() from _TIMES.
        return {
            "timestamp": None,
            "timestamp_desc": None,
            "kind": _TIMES[artifact_type][0],
            "artifact_type": artifact_type,
            "computer_name": None,  # set by run()
            "user": user,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": data,
        }

    try:
        containers_table = _open_table(esedb_file, "Containers")
        if containers_table is None:
            log.warning("%s has no Containers table -- not a recognized WebCache file?", dat_path)
            return [], stats

        # --- Containers and their Container_N tables ---
        for i in range(containers_table.get_number_of_records()):
            try:
                cvals = _get_record_values(containers_table, i)
            except OSError as exc:
                log.warning("Could not read Containers record %d in %s: %s", i, dat_path, exc)
                continue

            container_id = cvals.get("ContainerId")
            container_name = cvals.get("Name") or ""
            access_time = _filetime_to_iso(cvals.get("LastAccessTime"))

            records.append(envelope("webcache:containers", {
                "container_identifier": container_id,
                "name": container_name,
                "directory": cvals.get("Directory"),
                "set_identifier": cvals.get("SetId"),
                "access_time": access_time,
                "scavenge_time": _filetime_to_iso(cvals.get("LastScavengeTime")),
            }))
            stats["containers_found"] += 1

            if container_id is None or not container_name:
                continue
            if container_name in _IGNORED_CONTAINER_NAMES:
                log.debug("Skipping ignored container: %s (id=%s)", container_name, container_id)
                continue
            if container_name not in _SUPPORTED_CONTAINER_NAMES and not container_name.startswith("MSHist"):
                continue

            container_table = _open_table(esedb_file, f"Container_{container_id}")
            if container_table is None:
                continue

            apply_header_mapping = container_name == "Content"
            for j in range(container_table.get_number_of_records()):
                try:
                    rvals = _get_record_values(container_table, j)
                except OSError as exc:
                    log.warning("Could not read Container_%s record %d: %s", container_id, j, exc)
                    continue

                creation_time = _filetime_to_iso(rvals.get("CreationTime"))
                modification_time = _filetime_to_iso(rvals.get("ModifiedTime"))
                access_time = _filetime_to_iso(rvals.get("AccessedTime"))
                synchronization_time = _filetime_to_iso(rvals.get("SyncTime"))

                records.append(envelope("webcache:container", {
                    "container_identifier": container_id,
                    "container_name": container_name,
                    "entry_identifier": rvals.get("EntryId"),
                    "cache_identifier": rvals.get("CacheId"),
                    "url": _clean_url(rvals.get("Url")),
                    "redirect_url": rvals.get("RedirectUrl"),
                    "cached_filename": rvals.get("Filename"),
                    "cached_file_size": rvals.get("FileSize"),
                    "file_extension": rvals.get("FileExtension"),
                    "access_count": rvals.get("AccessCount"),
                    "synchronization_count": rvals.get("SyncCount"),
                    "creation_time": creation_time,
                    "modification_time": modification_time,
                    "access_time": access_time,
                    "expiration_time": _filetime_to_iso(rvals.get("ExpiryTime")),
                    "post_check_time": _filetime_to_iso(rvals.get("PostCheckTime")),
                    "synchronization_time": synchronization_time,
                    "request_headers": _convert_headers(rvals.get("RequestHeaders")) if apply_header_mapping else None,
                    "response_headers": _convert_headers(rvals.get("ResponseHeaders")) if apply_header_mapping else None,
                }))
                stats["records_parsed"] += 1

        # --- CookieEntryEx_N ---
        # N is a PartitionsEx TableId, not a ContainerId (Plaso looks these up
        # by ContainerId, which misses tables), so enumerate the tables directly.
        partitions = _partitions_by_table_id(esedb_file)
        for table_id, cookie_table in _cookie_tables(esedb_file):
            partition = partitions.get(table_id, {})
            for j in range(cookie_table.get_number_of_records()):
                try:
                    rvals = _get_record_values(cookie_table, j)
                except OSError as exc:
                    log.warning("Could not read CookieEntryEx_%s record %d: %s", table_id, j, exc)
                    continue

                mod_time = _filetime_to_iso(rvals.get("LastModified"))
                raw_value = rvals.get("Value")
                records.append(envelope("webcache:cookie", {
                    "table_identifier": table_id,
                    "partition_identifier": partition.get("PartitionId"),
                    "partition_directory": partition.get("Directory"),
                    "entry_identifier": rvals.get("EntryId"),
                    "cookie_name": _cookie_bytes_to_str(rvals.get("Name")),
                    "cookie_value": _cookie_bytes_to_str(raw_value),
                    "cookie_value_raw": _hex(raw_value),
                    "cookie_hash": _hex(rvals.get("CookieHash")),
                    "request_domain": rvals.get("RDomain"),
                    "flags": rvals.get("Flags"),
                    "modification_time": mod_time,
                    "expiration_time": _filetime_to_iso(rvals.get("Expires")),
                }))
                stats["records_parsed"] += 1

        # --- LeakFiles ---
        leak_table = _open_table(esedb_file, "LeakFiles")
        if leak_table is not None:
            for i in range(leak_table.get_number_of_records()):
                try:
                    lvals = _get_record_values(leak_table, i)
                except OSError:
                    continue
                creation_time = _filetime_to_iso(lvals.get("CreationTime"))
                records.append(envelope("webcache:leak_file", {
                    "leak_identifier": lvals.get("LeakId"),
                    "cached_filename": lvals.get("Filename"),
                    "creation_time": creation_time,
                }))
                stats["records_parsed"] += 1

        # --- Partitions / PartitionsEx ---
        for table_name in ("Partitions", "PartitionsEx"):
            part_table = _open_table(esedb_file, table_name)
            if part_table is None:
                continue
            for i in range(part_table.get_number_of_records()):
                try:
                    pvals = _get_record_values(part_table, i)
                except OSError:
                    continue
                scavenge_time = _filetime_to_iso(pvals.get("LastScavengeTime"))
                records.append(envelope("webcache:partitions", {
                    "partition_identifier": pvals.get("PartitionId"),
                    "partition_type": pvals.get("PartitionType"),
                    "table_identifier": pvals.get("TableId"),
                    "directory": pvals.get("Directory"),
                    "scavenge_time": scavenge_time,
                }))
                stats["records_parsed"] += 1

        macb = {
            field: getattr(source_macb, field, None)
            for field in ("created", "modified", "accessed", "mft_entry_modified")
        }
        for rec in records:
            rec["data"]["source_macb"] = dict(macb)

        stats["ok"] = True
        return _apply_times(records), stats

    finally:
        esedb_file.close()
        fh.close()


def _apply_times(records: list[dict]) -> list[dict]:
    """Set each record's timestamp from _TIMES and add a time_event per further time."""
    out: list[dict] = []
    for rec in records:
        out.append(rec)
        present = [(field, desc) for field, desc in _TIMES[rec["artifact_type"]][1] if rec["data"].get(field)]
        if not present:
            continue
        (field, desc), rest = present[0], present[1:]
        rec["timestamp"], rec["timestamp_desc"] = rec["data"][field], desc
        for field, desc in rest:
            out.append({
                **rec,
                "timestamp": rec["data"][field],
                "timestamp_desc": desc,
                "kind": "event",
                "artifact_type": "webcache:time_event",
                "data": {
                    "event": field,
                    "record_type": rec["artifact_type"],
                    **{k: rec["data"][k] for k in _EVENT_CONTEXT_FIELDS if k in rec["data"]},
                },
            })
    return out


def iter_webcache_files(path: Path) -> Iterator[Path]:
    """A file is always yielded; a directory is searched for WebCacheV<NN>*.dat."""
    if path.is_file():
        yield path
        return
    if path.is_dir():
        # past a folder or file a damaged image can't give (walk_files: logged, the rest parsed)
        yield from walk_files(path, lambda p: bool(_WEBCACHE_NAME_RE.match(p.name)), logger=log)
        return
    log.error("Path does not exist: %s", path)


def run(
    target: Path,
    computer_name: Optional[str] = None,
    source_macb_lookup: Optional[dict] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse every WebCache database under `target`."""
    all_records: list[dict] = []
    stats = {"files_found": 0, "files_parsed": 0, "files_failed": 0, "records_parsed": 0}
    macb_lookup = source_macb_lookup or {}

    for dat_path in iter_webcache_files(target):
        stats["files_found"] += 1
        records, file_stats = parse_file(
            dat_path, source_macb=macb_lookup.get(str(dat_path)), evidence_paths=evidence_paths,
        )
        if not file_stats["ok"]:
            stats["files_failed"] += 1
            continue

        stats["files_parsed"] += 1
        stats["records_parsed"] += len(records)
        for rec in records:
            rec["computer_name"] = computer_name
        all_records.extend(records)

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
    fieldnames = [
        "timestamp", "timestamp_desc", "kind", "artifact_type", "computer_name", "user", "source_path",
        "url", "cookie_name", "request_domain", "cached_filename", "data_json",
    ]
    writer = csv.DictWriter(out, fieldnames=fieldnames)
    writer.writeheader()
    for rec in records:
        d = rec["data"]
        writer.writerow({
            "timestamp": rec["timestamp"],
            "timestamp_desc": rec["timestamp_desc"],
            "kind": rec["kind"],
            "artifact_type": rec["artifact_type"],
            "computer_name": rec["computer_name"],
            "user": rec["user"],
            "source_path": rec["source_path"],
            "url": d.get("url"),
            "cookie_name": d.get("cookie_name"),
            "request_domain": d.get("request_domain"),
            "cached_filename": d.get("cached_filename"),
            "data_json": json.dumps(d),
        })


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Parse Internet Explorer / legacy Edge WebCacheV01.dat (ESE) files.",
    )
    parser.add_argument("target", type=Path, help="A WebCache .dat file, or a directory to search")
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    records, stats = run(args.target, computer_name=args.comp_name)

    out = open(args.output, "w", newline="" if args.format == "csv" else None) if args.output else sys.stdout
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
