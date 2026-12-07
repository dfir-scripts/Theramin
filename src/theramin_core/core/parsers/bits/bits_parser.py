#!/usr/bin/env python3
r"""
bits_parser.py -- BITS job queue, %ALLUSERSPROFILE%\Microsoft\Network\Downloader\qmgr.db (Windows 10 1607+).

qmgr.db is an ESE database; each Jobs/Files row's Blob holds one record in
the same byte grammar the older qmgr0/1.dat files used. Jobs blobs start
with a 16-byte copy of the row GUID; jobs reference their files by GUID.
The pre-1607 qmgr0.dat/qmgr1.dat format and carving of deleted records
are not covered.

Records: bits:job (and bits:orphaned_file for a file no job references) is
config, timed by the job's ModifiedTime; each job CreationTime/ModifiedTime
and file creation time (FireEye's "appears to correlate to creation time",
29 bytes past the volume GUID) is a bits:job_event.

Runs as a standalone script, installed as th_bits_parser.py.

Credits:
  - _parse_qmgr10_job / _parse_qmgr10_file / run() are a port of FireEye/
    Mandiant's BitsParser (github.com/fireeye/BitsParser) parse_qmgr10_job /
    parse_qmgr10_file / load_qmgr10_db.
  - CONTROL/FILE/JOB record grammar from ANSSI-FR's bits_parser
    (github.com/ANSSI-FR/bits_parser, bits/structs.py).
  - ESE access via pyesedb from libyal's libesedb, Joachim Metz.

Usage:
    bits_parser.py qmgr.db -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

try:
    import pyesedb
except ImportError:
    sys.exit("Missing dependency: pyesedb (already used by srum_parser.py/webcache.py). Install with:\n    pip install libesedb-python --break-system-packages")

log = logging.getLogger("bits_parser")
SOURCE_TOOL = "bits_parser.py (verified against ANSSI-FR bits_parser + FireEye/Mandiant BitsParser)"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

_XFER_HEADER = bytes.fromhex("36DA56776F515A43ACAC44A248FFF34D")
assert len(_XFER_HEADER) == 16

_JOB_TYPES = {0: "download", 1: "upload", 2: "upload_reply"}
_PRIORITIES = {0: "foreground", 1: "high", 2: "normal", 3: "low"}
_STATES = {
    0: "queued", 1: "connecting", 2: "transferring", 3: "suspended", 4: "error",
    5: "transient_error", 6: "transferred", 7: "acknowledged", 8: "cancelled",
}
_NOTIFY_FLAG_BITS = (
    (1, "BG_NOTIFY_JOB_TRANSFERRED"),
    (2, "BG_NOTIFY_JOB_ERROR"),
    (4, "BG_NOTIFY_DISABLE"),
    (8, "BG_NOTIFY_JOB_MODIFICATION"),
    (16, "BG_NOTIFY_FILE_TRANSFERRED"),
)


def _decode_flags(value: int) -> list[str]:
    return [name for bit, name in _NOTIFY_FLAG_BITS if value & bit]


def _filetime_to_iso(value: int) -> Optional[str]:
    if value in (0, 0x7FFFFFFFFFFFFFFF):
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


class _ParseError(Exception):
    pass


class _Cursor:

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    def read(self, n: int) -> bytes:
        chunk = self.data[self.pos:self.pos + n]
        if len(chunk) < n:
            raise _ParseError(f"truncated: wanted {n} bytes at {self.pos}, got {len(chunk)}")
        self.pos += n
        return chunk

    def skip(self, n: int) -> None:
        if self.pos + n > len(self.data):
            raise _ParseError(f"truncated: cannot skip {n} bytes at {self.pos}")
        self.pos += n

    def u32(self) -> int:
        return struct.unpack("<L", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def uuid_le(self) -> str:
        return str(uuid.UUID(bytes_le=self.read(16)))

    def pascal_utf16(self) -> Optional[str]:
        char_count = self.u32()
        raw = self.read(char_count * 2)
        try:
            return raw.decode("utf-16-le").strip("\x00")
        except UnicodeDecodeError:
            return None

    def read_until(self, stop: bytes) -> bytes:
        idx = self.data.find(stop, self.pos)
        if idx == -1:
            raise _ParseError(f"delimiter {stop.hex()} not found from position {self.pos}")
        result = self.data[self.pos:idx]
        self.pos = idx
        return result


def _parse_control(cur: _Cursor) -> dict:
    job_type = cur.u32()
    priority = cur.u32()
    state = cur.u32()
    cur.skip(4)
    job_id = cur.uuid_le()
    name = cur.pascal_utf16()
    desc = cur.pascal_utf16()
    cmd = cur.pascal_utf16()
    args = cur.pascal_utf16()
    sid = cur.pascal_utf16()
    flags = cur.u32()
    cur.read_until(_XFER_HEADER)
    return {
        "job_id": job_id,
        "job_type": _JOB_TYPES.get(job_type, job_type),
        "priority": _PRIORITIES.get(priority, priority),
        "state": _STATES.get(state, state),
        "name": name,
        "description": desc,
        "command": cmd,
        "arguments": args,
        "owner_sid": sid,
        "flags": _decode_flags(flags),
    }


def _parse_metadata(cur: _Cursor) -> dict:
    error_count = cur.u32()
    errors = []
    for _ in range(error_count):
        code = cur.u64()
        stat1, stat2, stat3, stat4 = cur.u32(), cur.u32(), cur.u32(), cur.u32()
        cur.skip(1)
        errors.append({"code": code, "stat1": stat1, "stat2": stat2, "stat3": stat3, "stat4": stat4})
    transient_error_count = cur.u32()
    retry_delay = cur.u32()
    timeout = cur.u32()
    ctime = _filetime_to_iso(cur.u64())
    mtime = _filetime_to_iso(cur.u64())
    other_time0 = _filetime_to_iso(cur.u64())
    cur.skip(14)
    other_time1 = _filetime_to_iso(cur.u64())
    other_time2 = _filetime_to_iso(cur.u64())
    return {
        "error_count": error_count,
        "errors": errors,
        "transient_error_count": transient_error_count,
        "retry_delay": retry_delay,
        "timeout": timeout,
        "created": ctime,
        "modified": mtime,
        "other_time0": other_time0,
        "other_time1": other_time1,
        "other_time2": other_time2,
    }


def _parse_job_blob(job_data: bytes) -> dict:
    cur = _Cursor(job_data)
    control = _parse_control(cur)
    cur.read(16)
    file_count = cur.u32()
    cur.read_until(_XFER_HEADER)
    cur.read(16)
    metadata = _parse_metadata(cur)
    return {**control, "file_count": file_count, **metadata}


def _extract_file_reference_guids(job_data: bytes) -> list[bytes]:
    parts = job_data.split(_XFER_HEADER)
    if len(parts) < 2:
        return []
    ref_data = parts[1]
    if len(ref_data) < 4:
        return []
    num_refs = struct.unpack_from("<L", ref_data, 0)[0]
    if 4 + num_refs * 16 > len(ref_data):
        return []
    return [ref_data[4 + i * 16:4 + (i + 1) * 16] for i in range(num_refs)]


def _parse_file_blob(file_data: bytes) -> dict:
    colon_idx = file_data.find(b"\x3a")
    if colon_idx < 6:
        raise _ParseError("no usable ':' marker to realign dest_fn against")
    cur = _Cursor(file_data, colon_idx - 6)
    dest_fn = cur.pascal_utf16()
    src_fn = cur.pascal_utf16()
    tmp_fn = cur.pascal_utf16()
    download_size = cur.u64()
    transfer_size = cur.u64()
    cur.skip(1)
    drive = cur.pascal_utf16()
    vol_guid = cur.pascal_utf16()

    created = None
    ctime_off = cur.pos + 29
    if ctime_off + 8 <= len(file_data):
        created = _filetime_to_iso(struct.unpack_from("<Q", file_data, ctime_off)[0])

    return {
        "dest_file": dest_fn,
        "source_url": src_fn,
        "tmp_file": tmp_fn,
        "download_size": download_size if download_size != 0xFFFFFFFFFFFFFFFF else None,
        "transfer_size": transfer_size if transfer_size != 0xFFFFFFFFFFFFFFFF else None,
        "drive": drive,
        "vol_guid": vol_guid,
        "created": created,
    }


def _parse_qmgr10_job(job_data: bytes) -> Optional[dict]:
    """Jobs-table Blob -> job dict (port of BitsParser's parse_qmgr10_job)."""
    if len(job_data) < 128:
        return None
    try:
        name_length = struct.unpack_from("<L", job_data, 32)[0]
    except struct.error:
        return None
    if 32 + name_length * 2 > len(job_data):
        return None

    try:
        job = _parse_job_blob(job_data)
    except _ParseError:
        try:
            job = _parse_control(_Cursor(job_data))
        except _ParseError:
            return None

    job["file_reference_guids"] = _extract_file_reference_guids(job_data)
    return job


def _parse_qmgr10_file(file_data: bytes) -> Optional[dict]:
    """Files-table Blob -> file dict (port of BitsParser's parse_qmgr10_file)."""
    if len(file_data) < 256:
        return None
    try:
        name_length = struct.unpack_from("<L", file_data, 0)[0]
    except struct.error:
        return None
    if 4 + name_length * 2 > len(file_data):
        return None
    try:
        return _parse_file_blob(file_data)
    except _ParseError:
        return None


def _find_table(esedb_file, name: str):
    try:
        return esedb_file.get_table_by_name(name)
    except Exception:  # noqa: BLE001
        return None


def _column_index(table, name: str) -> dict[str, int]:
    return {table.get_column(i).name: i for i in range(table.number_of_columns)}


def _get_value_bytes(record, idx: Optional[int]) -> Optional[bytes]:
    if idx is None:
        return None
    try:
        if record.is_long_value(idx):
            lv = record.get_value_data_as_long_value(idx)
            return lv.data if lv is not None else None
        return record.get_value_data(idx)
    except Exception:  # noqa: BLE001
        return None


def _envelope(timestamp, timestamp_desc, kind, artifact_type, computer_name, source_path, data) -> dict:
    return {
        "timestamp": timestamp,
        "timestamp_desc": timestamp_desc if timestamp else None,
        "kind": kind,
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": None,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": data,
    }


def _build_records(data: dict, artifact_type: str, computer_name: Optional[str], source_path: str) -> list[dict]:
    """A job (or orphaned file) as config, timed by the job's ModifiedTime, plus
    one bits:job_event per job and file time. other_time0..2 have no known
    meaning and stay in data."""
    records = [_envelope(data.get("modified"), "Content Modification Time", "config",
                         artifact_type, computer_name, source_path, data)]
    job = {k: data.get(k) for k in ("job_id", "name", "command", "arguments", "owner_sid") if k in data}
    for event, field, desc in (("job_created", "created", "Creation Time"),
                               ("job_modified", "modified", "Content Modification Time")):
        if data.get(field):
            records.append(_envelope(data[field], desc, "event", "bits:job_event", computer_name, source_path,
                                     {"event": event, **job}))
    for f in data.get("files") or []:
        if f.get("created"):
            records.append(_envelope(f["created"], "Creation Time", "event", "bits:job_event", computer_name,
                                     source_path, {"event": "file_created", **job,
                                                   "dest_file": f.get("dest_file"), "source_url": f.get("source_url")}))
    return records


def run(
    bits_db_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse qmgr.db (a pathlib.Path or a dissect virtual path). Never raises."""
    stats = {
        "ok": False, "jobs_found": 0, "files_found": 0,
        "files_correlated": 0, "orphaned_files": 0,
    }
    source_path = (evidence_paths or {}).get(str(bits_db_path), str(bits_db_path))
    try:
        fh = bits_db_path.open("rb")
        esedb_file = pyesedb.file()
        esedb_file.open_file_object(fh)
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not open %s as an ESE database: %s: %s", bits_db_path, type(exc).__name__, exc)
        return [], stats

    try:
        jobs_table = _find_table(esedb_file, "Jobs")
        files_table = _find_table(esedb_file, "Files")
        if jobs_table is None or files_table is None:
            log.warning("%s has no Jobs/Files table -- not a recognized (Win10+) BITS database", bits_db_path)
            return [], stats

        files_cols = _column_index(files_table, "Files")
        f_id_idx, f_blob_idx = files_cols.get("Id"), files_cols.get("Blob")
        stats["files_found"] = files_table.number_of_records

        file_entries: dict[bytes, dict] = {}
        for i in range(files_table.number_of_records):
            try:
                record = files_table.get_record(i)
            except Exception as exc:  # noqa: BLE001
                log.debug("Could not read Files row %d: %s", i, exc)
                continue
            guid = _get_value_bytes(record, f_id_idx)
            blob = _get_value_bytes(record, f_blob_idx) or b""
            parsed = _parse_qmgr10_file(blob)
            if guid and parsed:
                file_entries[guid] = parsed

        jobs_cols = _column_index(jobs_table, "Jobs")
        j_id_idx, j_blob_idx = jobs_cols.get("Id"), jobs_cols.get("Blob")
        stats["jobs_found"] = jobs_table.number_of_records

        records: list[dict] = []
        correlated: set[bytes] = set()
        for i in range(jobs_table.number_of_records):
            try:
                record = jobs_table.get_record(i)
            except Exception as exc:  # noqa: BLE001
                log.debug("Could not read Jobs row %d: %s", i, exc)
                continue
            blob = _get_value_bytes(record, j_blob_idx) or b""
            if len(blob) <= 16:
                continue
            job = _parse_qmgr10_job(blob[16:])
            if job is None:
                continue

            resolved_files = []
            for ref_guid in job.pop("file_reference_guids", []):
                fentry = file_entries.get(ref_guid)
                if fentry:
                    resolved_files.append(fentry)
                    correlated.add(ref_guid)
            job["files"] = resolved_files
            records.extend(_build_records(job, "bits:job", computer_name, source_path))

        orphaned = 0
        for fguid, fentry in file_entries.items():
            if fguid in correlated:
                continue
            orphaned += 1
            records.extend(_build_records({"files": [fentry]}, "bits:orphaned_file", computer_name, source_path))

        stats["files_correlated"] = len(correlated)
        stats["orphaned_files"] = orphaned
        stats["ok"] = True
    finally:
        esedb_file.close()
        fh.close()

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
    parser = argparse.ArgumentParser(description="Parse a Windows 10+ BITS job queue database (qmgr.db).")
    parser.add_argument("qmgr_db", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.qmgr_db, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("qmgr.db could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
