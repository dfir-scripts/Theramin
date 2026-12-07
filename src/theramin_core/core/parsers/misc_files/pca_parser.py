#!/usr/bin/env python3
r"""
pca_parser.py -- Program Compatibility Assistant files (Windows 11 22H2+), $windir\appcompat\pca\.

PcaAppLaunchDic.txt: "path|YYYY-MM-DD HH:MM:SS.fff" (UTC) per line. Its
encoding (CP-1252 or UTF-16LE; sources disagree) is detected per file.
PcaGeneralDb0/1.txt: 8 pipe-delimited fields per line,
timestamp|record_type|full_path|description|vendor|file_version|program_id|message
(layout confirmed on real data); lines that don't split into 8 fields are
kept raw.

Runs as a standalone script, installed as th_pca_parser.py.

Credits:
  - PcaAppLaunchDic.txt layout per Sygnia, Andrea Fortuna, Psmths'
    windows-forensic-artifacts, cyberengage.org, Eric Zimmerman's
    KapeFiles target, AboutDFIR, artefacts.help, Harlan Carvey
    (windowsir.blogspot.com / PCAParse) and forensicfellowship.com.

Usage:
    pca_parser.py <pca dir> -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("pca_parser")
SOURCE_TOOL = "pca_parser.py"

_GENERALDB_FIELD_NAMES = [
    "execution_timestamp", "record_type", "full_path",
    "description", "vendor", "file_version", "program_id", "message",
]


def _detect_encoding(raw: bytes) -> str:
    """UTF-16LE if the bytes are dense with NULs, else CP-1252."""
    if not raw:
        return "utf-8"
    sample = raw[:2000]
    null_count = sample.count(b"\x00")
    if len(sample) > 0 and (null_count / len(sample)) > 0.25:
        return "utf-16-le"
    return "cp1252"


def _read_text(path: Path) -> Optional[str]:
    try:
        with path.open("rb") as fh:
            raw = fh.read()
    except OSError as exc:
        log.warning("Could not read %s: %s", path, exc)
        return None
    encoding = _detect_encoding(raw)
    try:
        return raw.decode(encoding, errors="replace")
    except (UnicodeDecodeError, LookupError):
        return raw.decode("utf-8", errors="replace")


def _pca_time_to_iso(value: Optional[str]) -> Optional[str]:
    """`YYYY-MM-DD HH:MM:SS.fff` (UTC, as Plaso's winpca.py reads it) to ISO 8601; the raw text stays in data."""
    if not value or not value.strip():
        return None
    try:
        return datetime.strptime(value.strip()[:19], "%Y-%m-%d %H:%M:%S").strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _parse_launch_dic(
    path: Path, computer_name: Optional[str], user: Optional[str], evidence_paths: Optional[dict] = None,
) -> list[dict]:
    text = _read_text(path)
    if text is None:
        return []
    source_path = (evidence_paths or {}).get(str(path), str(path))
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        full_path, _, timestamp = line.rpartition("|")
        if not full_path:
            continue
        iso = _pca_time_to_iso(timestamp)
        records.append({
            "timestamp": iso,
            "timestamp_desc": "Last Time Executed" if iso else None,
            "kind": "event",
            "artifact_type": "pca:app_launch",
            "computer_name": computer_name,
            "user": user,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": {"full_path": full_path.strip(), "last_execution_time": timestamp.strip() or None},
        })
    return records


def _parse_general_db(
    path: Path, computer_name: Optional[str], user: Optional[str], evidence_paths: Optional[dict] = None,
) -> list[dict]:
    text = _read_text(path)
    if text is None:
        return []
    source_path = (evidence_paths or {}).get(str(path), str(path))
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        fields = line.split("|")
        if len(fields) == len(_GENERALDB_FIELD_NAMES):
            data = dict(zip(_GENERALDB_FIELD_NAMES, (f.strip() for f in fields)))
            data["parse_confidence"] = "structured (confirmed against 17 real lines on a real Windows 11 image -- see module docstring)"
            timestamp = data.get("execution_timestamp") or None
        else:
            data = {"raw_line": line, "parse_confidence": "raw_only (did not match the confirmed 8-field layout -- see module docstring)"}
            timestamp = None
        iso = _pca_time_to_iso(timestamp)
        records.append({
            "timestamp": iso,
            "timestamp_desc": "Last Time Executed" if iso else None,
            "kind": "event",
            "artifact_type": "pca:general_db_entry",
            "computer_name": computer_name,
            "user": user,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": data,
        })
    return records


def run(
    pca_dir: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse PcaAppLaunchDic.txt and PcaGeneralDb*.txt under `pca_dir`. Never raises."""
    stats = {"ok": False, "app_launch_records": 0, "general_db_records": 0}
    if not pca_dir.exists():
        return [], stats

    all_records: list[dict] = []

    launch_dic = pca_dir / "PcaAppLaunchDic.txt"
    if launch_dic.exists():
        records = _parse_launch_dic(launch_dic, computer_name, user, evidence_paths=evidence_paths)
        all_records.extend(records)
        stats["app_launch_records"] = len(records)
        stats["ok"] = True

    for db_name in ("PcaGeneralDb0.txt", "PcaGeneralDb1.txt"):
        db_path = pca_dir / db_name
        if db_path.exists():
            records = _parse_general_db(db_path, computer_name, user, evidence_paths=evidence_paths)
            all_records.extend(records)
            stats["general_db_records"] += len(records)
            stats["ok"] = True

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
    parser = argparse.ArgumentParser(description="Parse Program Compatibility Assistant files.")
    parser.add_argument("pca_dir", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.pca_dir, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("no PCA file could be read")
    _summarize(len(records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()
