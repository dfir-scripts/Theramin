#!/usr/bin/env python3
r"""
prefetchruncounts.py -- Windows Prefetch (.pf) files, including Windows 10/11 compressed prefetch.

Records: one prefetch_metadata per .pf file (run count, volumes, loaded
files) and one prefetch_run_event per stored last-run time (up to 8). The
loaded-file list belongs to the file, not to any one run.

Runs as a standalone script, installed as th_prefetch_parser.py.

Credits:
  - A revision of dfir-scripts/prefetchruncounts
    (github.com/dfir-scripts/prefetchruncounts).
  - Parsing and decompression via pyscca from libyal's libscca, Joachim
    Metz (pip install libscca-python).

source_macb holds the .pf file's own MACB times from the source image when
a caller supplies them (theramin's own runs don't); otherwise all None.
local_copy_extraction_time is only when the local copy was written.

--format csv adds one prefetch_loaded_file row per loaded file.

Usage:
    prefetchruncounts.py Prefetch/ -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME] [-v]
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

try:
    from theramin_core.core.parsers.walk import walk_files
except ImportError:  # a standalone copy of this file: without the package, Path.rglob as before (an unreadable
    def walk_files(root, keep=None, skipped=None, logger=None):  # folder or file then stops it, as it used to)
        return iter([p for p in sorted(root.rglob("*")) if p.is_file() and (keep is None or keep(p))])

import pyscca

log = logging.getLogger("prefetchruncounts")

SOURCE_TOOL = "prefetchruncounts.py (pyscca)"


@dataclass
class SourceMACB:
    """The .pf file's own times on the source volume, when a caller passes them (any dataclass with these
    fields works).
    """
    created: Optional[str] = None
    modified: Optional[str] = None
    accessed: Optional[str] = None
    mft_entry_modified: Optional[str] = None


@dataclass
class VolumeInfo:
    device_path: Optional[str]
    serial_number: Optional[str]
    volume_created: Optional[str]


@dataclass
class LoadedFile:
    index: int
    filename: str
    file_reference: Optional[int]


@dataclass
class PrefetchMetadata:
    """One per .pf file."""
    executable_name: str
    prefetch_filename: str
    prefetch_hash: str
    format_version: int
    run_count: int
    number_of_volumes: int
    volumes: list[VolumeInfo]
    loaded_files: list[LoadedFile]
    source_path: str
    source_macb: SourceMACB
    local_copy_extraction_time: Optional[str]


@dataclass
class PrefetchRunEvent:
    """One per stored last-run time."""
    run_timestamp: str
    executable_name: str
    prefetch_filename: str
    prefetch_hash: str
    run_index: int  # 1 = most recent stored slot
    run_count: int
    absolute_run_number: int  # run_count - (run_index - 1)
    source_path: str


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unreadable_reason(data: bytes) -> Optional[str]:
    """Why bytes libscca refused aren't a prefetch file, when that can be said plainly; else None.
    Windows 8.1+ compresses prefetch files (MAM + version byte, then XPRESS Huffman); the uncompressed
    form has "SCCA" at offset 4. A file whose clusters were never written reads as all zeros."""
    if not data:
        return "empty file (0 bytes)"
    if not data.strip(b"\0"):
        return f"all zero bytes ({len(data):,} bytes): the file's content was never written or was wiped"
    if data[:3] == b"MAM" or data[4:8] == b"SCCA":
        return None
    return (f"not a prefetch file: no MAM (compressed) or SCCA header, starts {data[:8].hex(' ').upper()}"
            " -- overwritten, or copied while Windows was writing it")


def parse_file(
    prefetch_path: Path,
    source_macb: Optional[SourceMACB] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[Optional[PrefetchMetadata], list[PrefetchRunEvent]]:
    """Parse one .pf file -> (metadata, run_events); metadata is None if it
    couldn't be read. `prefetch_path` may be a pathlib.Path or a dissect virtual path.
    """
    source_path = (evidence_paths or {}).get(str(prefetch_path), str(prefetch_path))
    try:
        stat = prefetch_path.stat()
        local_copy_extraction_time = _iso(datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc))

        fh = prefetch_path.open("rb")
        scca = pyscca.file()
        scca.open_file_object(fh)
    except OSError as exc:
        try:
            with prefetch_path.open("rb") as raw:
                reason = _unreadable_reason(raw.read(16 << 20))
        except OSError:
            reason = None
        log.warning("Could not parse %s: %s", prefetch_path, reason or exc)
        return None, []

    try:
        exe_name = str(scca.executable_filename)
        pf_hash = format(scca.prefetch_hash, "X")
        run_count = int(scca.run_count)
        format_version = int(scca.format_version)
        number_of_volumes = int(scca.number_of_volumes)

        run_events: list[PrefetchRunEvent] = []
        # Dedup on the raw FILETIME: slots can hold distinct runs within the same second.
        seen_raw_timestamps: set[int] = set()
        # Formats 17 (XP, 2003) and 23 (Vista, 7, 2008 R2) keep one last-run time, 26 (8.1) and 30 (10, 11) eight.
        # libscca refuses an index past what the file has: asking a version-23 file for slot 1 raised, and the whole
        # file (run count, its run, volumes, loaded files) was lost -- every .pf of two Windows 7 hosts (2026-11-14).
        slots = 1 if format_version < 26 else 8
        for i in range(slots):
            try:
                raw_ts = scca.get_last_run_time_as_integer(i)
            except OSError as exc:
                log.warning("Could not read last-run time %d of %s: %s", i + 1, prefetch_path, exc)
                break
            if raw_ts <= 0 or raw_ts in seen_raw_timestamps:
                continue
            seen_raw_timestamps.add(raw_ts)
            ts = _iso(scca.get_last_run_time(i))
            if ts is None:
                continue
            run_events.append(PrefetchRunEvent(
                run_timestamp=ts,
                executable_name=exe_name,
                prefetch_filename=prefetch_path.name,
                prefetch_hash=pf_hash,
                run_index=i + 1,
                run_count=run_count,
                absolute_run_number=run_count - i,
                source_path=source_path,
            ))

        volumes: list[VolumeInfo] = []
        for i in range(number_of_volumes):
            try:
                vol = scca.get_volume_information(i)
                volumes.append(VolumeInfo(
                    device_path=str(vol.device_path) if vol.device_path else None,
                    serial_number=(
                        format(vol.serial_number, "X") if vol.serial_number is not None else None
                    ),
                    volume_created=_iso(vol.creation_time),
                ))
            except OSError as exc:
                log.warning("Could not read volume %d info from %s: %s", i, prefetch_path, exc)

        loaded_files: list[LoadedFile] = []
        seen_files: set[str] = set()
        for idx, fm in enumerate(scca.file_metrics_entries):
            filename = str(fm.filename)
            if filename in seen_files:
                continue
            seen_files.add(filename)
            file_ref = None
            try:
                if fm.file_reference:
                    file_ref = int(fm.file_reference)
            except (AttributeError, OSError):
                pass
            loaded_files.append(LoadedFile(index=idx + 1, filename=filename, file_reference=file_ref))

        metadata = PrefetchMetadata(
            executable_name=exe_name,
            prefetch_filename=prefetch_path.name,
            prefetch_hash=pf_hash,
            format_version=format_version,
            run_count=run_count,
            number_of_volumes=number_of_volumes,
            volumes=volumes,
            loaded_files=loaded_files,
            source_path=source_path,
            source_macb=source_macb if source_macb is not None else SourceMACB(),
            local_copy_extraction_time=local_copy_extraction_time,
        )
        return metadata, run_events

    except OSError as exc:
        log.warning("Error reading fields from %s: %s", prefetch_path, exc)
        return None, []
    finally:
        scca.close()
        fh.close()


def iter_prefetch_files(path: Path) -> Iterator[Path]:
    """Yield .pf files (case-insensitive) under `path`, recursing into directories."""
    if path.is_file():
        if path.suffix.lower() == ".pf":
            yield path
        else:
            log.warning("Skipping %s: not a .pf file", path)
        return

    if path.is_dir():
        # past a folder or file a damaged image can't give (walk_files: logged, the rest parsed)
        yield from walk_files(path, lambda p: p.suffix.lower() == ".pf", logger=log)
        return

    log.error("Path does not exist: %s", path)


def to_envelope(
    record, artifact_type: str, timestamp: Optional[str], computer_name: Optional[str],
    timestamp_desc: Optional[str] = None, kind: str = "event",
) -> dict:
    """Wrap a dataclass record in the standard artifact envelope."""
    return {
        "timestamp": timestamp,
        "timestamp_desc": timestamp_desc if timestamp else None,
        "kind": kind,
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": None,
        "source_tool": SOURCE_TOOL,
        "source_path": record.source_path,
        "data": asdict(record),
    }


def run(
    target: Path,
    computer_name: Optional[str] = None,
    source_macb_lookup: Optional[dict[str, SourceMACB]] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse every .pf file under `target`. `source_macb_lookup` maps str(path) -> SourceMACB."""
    records: list[dict] = []
    stats = {"files_found": 0, "files_parsed": 0, "files_failed": 0}
    macb_lookup = source_macb_lookup or {}

    for pf_path in iter_prefetch_files(target):
        stats["files_found"] += 1
        metadata, run_events = parse_file(
            pf_path, source_macb=macb_lookup.get(str(pf_path)), evidence_paths=evidence_paths,
        )

        if metadata is None:
            stats["files_failed"] += 1
            continue

        stats["files_parsed"] += 1
        # The file's record is config, timed by the .pf file's own modification
        # time; each stored run time is its own event (Plaso's wording).
        records.append(to_envelope(
            metadata, "prefetch_metadata", metadata.source_macb.modified, computer_name,
            "Content Modification Time", kind="config",
        ))

        for event in run_events:
            desc = "Last Time Executed" if event.run_index == 1 else "Previous Last Time Executed"
            records.append(to_envelope(event, "prefetch_run_event", event.run_timestamp, computer_name, desc))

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

    fieldnames = [
        "record_type", "timestamp", "timestamp_desc", "kind", "computer_name", "executable_name",
        "prefetch_filename", "prefetch_hash", "run_index", "run_count",
        "absolute_run_number",
        "format_version", "number_of_volumes", "loaded_file_count",
        "load_file_index", "load_file_path", "file_reference",
        "source_created", "source_modified", "source_accessed",
        "source_mft_entry_modified", "local_copy_extraction_time",
        "source_path",
    ]
    writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for rec in records:
        row = {
            "record_type": rec["artifact_type"],
            "timestamp": rec["timestamp"],
            "timestamp_desc": rec["timestamp_desc"],
            "kind": rec["kind"],
            "computer_name": rec["computer_name"],
            "source_path": rec["source_path"],
            **rec["data"],
        }
        if rec["artifact_type"] == "prefetch_metadata":
            loaded_files = rec["data"].get("loaded_files", [])
            row["loaded_file_count"] = len(loaded_files)
            macb = rec["data"].get("source_macb") or {}
            row["source_created"] = macb.get("created")
            row["source_modified"] = macb.get("modified")
            row["source_accessed"] = macb.get("accessed")
            row["source_mft_entry_modified"] = macb.get("mft_entry_modified")
            writer.writerow(row)

            # CSV only: one extra row per loaded file.
            for loaded_file in loaded_files:
                writer.writerow({
                    "record_type": "prefetch_loaded_file",
                    "computer_name": rec["computer_name"],
                    "executable_name": rec["data"]["executable_name"],
                    "prefetch_filename": rec["data"]["prefetch_filename"],
                    "prefetch_hash": rec["data"]["prefetch_hash"],
                    "load_file_index": loaded_file.get("index"),
                    "load_file_path": loaded_file.get("filename"),
                    "file_reference": loaded_file.get("file_reference"),
                    "source_path": rec["source_path"],
                })
        else:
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
        description="Parse Windows Prefetch (.pf) files, including Windows 10/11's "
        "compressed format, using pyscca. Outputs JSONL by default.",
    )
    parser.add_argument("file_or_directory", type=Path, help="Path to a .pf file or a directory of them")
    parser.add_argument(
        "--format", choices=["jsonl", "json", "csv"], default="jsonl",
        help="Output format (default: jsonl)",
    )
    parser.add_argument("-o", "--output", type=Path, default=None, help="Write to this file instead of stdout")
    parser.add_argument("--comp-name", default=None, help="Computer name to stamp into every record's envelope")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging to stderr")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    records, stats = run(args.file_or_directory, computer_name=args.comp_name)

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
