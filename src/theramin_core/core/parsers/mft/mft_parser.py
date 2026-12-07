#!/usr/bin/env python3
r"""
mft_parser.py -- $MFT entries, with SI/FN timestamps and alternate data streams.

Runs as a standalone script, installed as th_mft_parser.py.

Credits:
  - Parsing via the `mft` package, Omer Ben-Amram
    (github.com/omerbenamram/mft, pip install "mft>=0.7.0").
  - ADS output checked against Eric Zimmerman's MFTECmd (IsAds).

Notes:
  - is_deleted = no ALLOCATED flag; is_directory = INDEX_PRESENT (or
    SPECIAL_INDEX_PRESENT) in the library's flags string.
  - ads: named $DATA attributes, attached to the base entry (streams in
    extension records belong to their base entry). Size is
    len(resident data); None for non-resident streams. Stream content is
    not emitted (the library's resident data is offset by 2 bytes).
  - extension_of: on an extension record (attributes of the base entry
    named, which didn't fit in its record; no $STANDARD_INFORMATION). The
    library also resolves a full_path for one from the $FILE_NAME it holds:
    it is not a file of its own.
  - hard_links: the entry's other paths, one per further non-DOS
    $FILE_NAME (System32 files are hard links to WinSxS); full_path is the
    one the library resolves. An in-use extension record's names belong to
    the base its header names, entry and sequence (read from the record:
    the library's own base sequence is 0). Checked against dissect.ntfs.
  - full_path: the library's, with each DOS 8.3 name in it replaced by
    that entry's long name (Win32, else POSIX; names in its extension
    records count), as the library's master does (best_name_of,
    src/entry.rs) but its 0.7.0 release doesn't.

Usage:
    mft_parser.py '$MFT' -o out.jsonl [--format jsonl|json|csv] [--csv-output out.csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import csv
import gc
import itertools
import json
import logging
import re
import struct
import sys
from array import array
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from mft import PyMftParser

log = logging.getLogger("mft_parser")
SOURCE_TOOL = "mft_parser.py (mft/omerbenamram)"


@dataclass
class SourceMACB:
    """The $MFT file's own times on the source volume, when a caller passes them (any object with these fields
    works); theramin's own runs don't.
    """
    created: Optional[str] = None
    modified: Optional[str] = None
    accessed: Optional[str] = None
    mft_entry_modified: Optional[str] = None


def _iso(value) -> Optional[str]:
    """The library's timestamps are already tz-aware datetimes -> ISO UTC string."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is not timezone.utc:
            value = value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return value.isoformat()[:19] + "Z"  # strftime's result, twice as fast (NTFS years are 1601-9999)
    return str(value)


def _iso_once(value, seen: dict) -> Optional[str]:
    """_iso(value), one str object for equal strings within `seen`."""
    if value is None:
        return None
    text = _iso(value)
    return seen.setdefault(text, text)


def _is_directory(flags: Optional[str]) -> Optional[bool]:
    if flags is None:
        return None
    return "INDEX_PRESENT" in flags


def _is_deleted(flags: Optional[str]) -> Optional[bool]:
    if flags is None:
        return None
    return "ALLOCATED" not in flags


def _ads_info(attr) -> dict:
    """One named $DATA attribute -> {name, size, resident}."""
    content = attr.attribute_content if attr.is_resident else None
    data = getattr(content, "data", None) if content is not None else None
    return {
        "name": attr.name,
        "size": len(data) if data is not None else None,
        "resident": bool(attr.is_resident),
    }


def _base_references(mft_path: Path, entry_ids: list[int]) -> list[tuple[int, int, int]]:
    """(entry, base entry, base sequence) from each extension record's own header (FILE_RECORD_SEGMENT_HEADER's
    BaseFileRecordSegment at 0x20, dissect.ntfs c_ntfs): the library reports the base's sequence as 0."""
    if not entry_ids:
        return []
    out = []
    with mft_path.open("rb") as fh:
        head = fh.read(0x20)
        size = struct.unpack_from("<I", head, 0x1C)[0] if len(head) == 0x20 else 0
        if not size:
            return []
        for entry_id in entry_ids:
            fh.seek(entry_id * size)
            header = fh.read(0x28)
            if len(header) == 0x28 and header[:4] == b"FILE":
                low, high, seq = struct.unpack_from("<IHH", header, 0x20)
                out.append((entry_id, low | (high << 32), seq))
    return out


def parse_file(
    mft_path: Path,
    computer_name: Optional[str] = None,
    source_macb: Optional[SourceMACB] = None,
    evidence_paths: Optional[dict] = None,
    volume: Optional[str] = None,
) -> tuple[list[dict], dict]:
    """Parse one $MFT. Never raises; stats["ok"] is False if it can't be opened.
    `mft_path` may be a pathlib.Path or a dissect virtual path. `volume` ("E:")
    marks a volume other than the Windows one: records then carry data.volume.
    """
    stats = new_stats()
    records = list(iter_file(mft_path, computer_name=computer_name, source_macb=source_macb,
                             evidence_paths=evidence_paths, volume=volume, stats=stats))
    return records, stats


def new_stats() -> dict:
    return {"ok": False, "entries_parsed": 0, "entries_failed": 0, "attributes_failed": 0}


def _open(mft_path):
    try:
        fh = mft_path.open("rb")
        return fh, PyMftParser(fh)
    except (OSError, ValueError) as exc:
        log.warning("Could not open %s: %s", mft_path, exc)
        return None, None


class _Index:
    """Per entry, flat by entry number (the first pass's ~770 bytes an entry as lists and tuples): its path
    (`paths`, {entry: library full_path}; an entry is known when it's here), sequence, whether it's a folder,
    and the folder of the $FILE_NAME its path ends in (-1: none) and whether that name is a DOS one."""

    def __init__(self):
        self.paths: dict[int, Optional[str]] = {}
        self.sequence = array("I")
        self.is_dir = bytearray()
        self.name_parent = array("q")
        self.dos = bytearray()

    def reserve(self, entry_id: int) -> None:
        grow = entry_id + 1 - len(self.is_dir)
        if grow > 0:
            self.sequence.extend([0] * grow)
            self.is_dir.extend(bytes(grow))
            self.name_parent.extend([-1] * grow)
            self.dos.extend(bytes(grow))

    def add(self, entry_id: int, sequence: int, full_path: Optional[str], is_dir: Optional[bool]) -> None:
        self.paths[entry_id] = full_path
        self.sequence[entry_id] = sequence
        self.is_dir[entry_id] = bool(is_dir)


def _index(mft_path, parser, stats: dict):
    """The first pass: what fixing paths, hard links and streams needs, for every entry, without its record.
    -> (items seen, _Index, names_by_entry, extension_names, ads_by_owner)."""
    seen = 0
    info = _Index()
    ads_by_owner: dict[int, list[dict]] = {}
    names_by_entry: dict[int, list[tuple]] = {}  # (parent entry, parent sequence, name, Win32 namespace)
    extension_names: list[tuple] = []  # (extension record, its $FILE_NAMEs)
    try:
        for entry_or_error in parser.entries():
            seen += 1
            if isinstance(entry_or_error, RuntimeError):
                stats["entries_failed"] += 1
                log.debug("Entry error in %s: %s", mft_path, entry_or_error)
                continue
            entry = entry_or_error

            names: list[tuple] = []
            entry_id = entry.entry_id
            full_path = entry.full_path
            last = (full_path or "").rpartition("/")[2]
            info.reserve(entry_id)
            for attr_or_error in entry.attributes():
                if isinstance(attr_or_error, RuntimeError):
                    stats["attributes_failed"] += 1
                    continue
                attr = attr_or_error
                if attr.type_name == "FileName":
                    content = attr.attribute_content
                    namespace = str(content.namespace)
                    if content.name == last and info.name_parent[entry_id] < 0:
                        info.name_parent[entry_id] = content.parent_entry_id
                        info.dos[entry_id] = namespace == "DOS"
                    if namespace != "DOS":
                        name = (content.parent_entry_id, content.parent_entry_sequence, content.name,
                                namespace in ("Win32", "Win32AndDos"))
                        if name not in names:
                            names.append(name)
                elif attr.type_name == "DATA" and attr.name:
                    owner = entry.base_entry_id or entry.entry_id
                    streams = ads_by_owner.setdefault(owner, [])
                    if not any(st["name"] == attr.name for st in streams):
                        streams.append(_ads_info(attr))

            info.add(entry_id, entry.sequence, full_path, _is_directory(entry.flags))
            if entry.base_entry_id:
                if names and _is_deleted(entry.flags) is False:
                    extension_names.append((entry.entry_id, names))
            elif names:
                names_by_entry[entry.entry_id] = names
    except Exception as exc:  # noqa: BLE001
        log.warning("Error while iterating MFT entries in %s: %s: %s", mft_path, type(exc).__name__, exc)
    return seen, info, names_by_entry, extension_names, ads_by_owner


def _links_and_paths(mft_path, info: "_Index", names_by_entry: dict, extension_names: list, ads_by_owner: dict,
                     stats: dict) -> dict:
    """After the first pass (an extension record can come after its base entry, a folder after its files):
    long paths into `info`, -> {entry: hard links}."""
    extension_names = dict(extension_names)
    for entry_id, base, base_seq in _base_references(mft_path, list(extension_names)):
        if base in info.paths and info.sequence[base] == base_seq:
            have = names_by_entry.setdefault(base, [])
            have += [n for n in extension_names[entry_id] if n not in have]
    if names_by_entry:
        stats["dos_names_replaced"] = _long_paths(info, names_by_entry)
    hard_links: dict[int, list] = {}
    for entry_id, names in names_by_entry.items():
        if len(names) < 2:
            continue
        own = info.paths[entry_id]
        links = []
        for parent_id, parent_seq, name, _ in names:
            if parent_id == 5:
                path = name
            elif (parent_id in info.paths and info.sequence[parent_id] == parent_seq and info.is_dir[parent_id]
                  and info.paths[parent_id]):
                path = info.paths[parent_id] + "/" + name
            else:
                continue
            if path != own and path not in links:
                links.append(path)
        if links:
            hard_links[entry_id] = links
    stats["hard_links"] = sum(len(v) for v in hard_links.values())
    stats["ads_streams"] = sum(len(v) for v in ads_by_owner.values())
    return hard_links


def iter_file(
    mft_path: Path,
    computer_name: Optional[str] = None,
    source_macb: Optional[SourceMACB] = None,
    evidence_paths: Optional[dict] = None,
    volume: Optional[str] = None,
    stats: Optional[dict] = None,
) -> Iterator[dict]:
    """parse_file()'s records one at a time, in two passes over the $MFT: names, paths and streams first
    (what fixing a record needs from other entries), then each record built and handed on. A 2-million-record
    $MFT held as records peaked at 3.7 GB. `stats` (new_stats()) is complete once the iterator is exhausted."""
    stats = stats if stats is not None else new_stats()
    source_path = (evidence_paths or {}).get(str(mft_path), str(mft_path))
    fh, parser = _open(mft_path)
    if fh is None:
        return
    # The index holds millions of objects and no reference cycles: the collector's full passes over it freed
    # nothing and grew with the file. Paused while it's built, then exempted (gc.freeze) while records go out.
    collecting = gc.isenabled()
    gc.disable()
    try:
        try:
            seen, info, names_by_entry, extension_names, ads_by_owner = _index(mft_path, parser, stats)
        finally:
            fh.close()
        hard_links = _links_and_paths(mft_path, info, names_by_entry, extension_names, ads_by_owner, stats)
        paths = info.paths
        del info, names_by_entry, extension_names
        gc.freeze()
    finally:
        if collecting:
            gc.enable()

    fh, parser = _open(mft_path)
    if fh is None:
        gc.unfreeze()
        return
    # One object for what every record repeats: ~700 of 2,281 bytes a record (DESKTOP-TEST001).
    macb = {
        "created": source_macb.created if source_macb else None,
        "modified": source_macb.modified if source_macb else None,
        "accessed": source_macb.accessed if source_macb else None,
        "mft_entry_modified": source_macb.mft_entry_modified if source_macb else None,
    }
    try:
        for entry_or_error in itertools.islice(parser.entries(), seen):
            if isinstance(entry_or_error, RuntimeError):
                continue
            entry = entry_or_error

            si = None
            fn = None
            for attr_or_error in entry.attributes():
                if isinstance(attr_or_error, RuntimeError):
                    continue
                attr = attr_or_error
                if attr.type_name == "StandardInformation" and si is None:
                    si = attr.attribute_content
                elif attr.type_name == "FileName" and fn is None:
                    fn = attr.attribute_content

            # Raw SI/FN facts only: judging timestomping is left to the analysis (summary, queries).
            times: dict = {}  # an entry's equal times as one string ($FN = $SI on 92% of DESKTOP-TEST001's)
            si_created, si_modified, si_accessed, si_mft_modified = (
                (_iso_once(si.created, times), _iso_once(si.modified, times), _iso_once(si.accessed, times),
                 _iso_once(si.mft_modified, times)) if si else (None, None, None, None))
            fn_created, fn_modified, fn_accessed, fn_mft_modified = (
                (_iso_once(fn.created, times), _iso_once(fn.modified, times), _iso_once(fn.accessed, times),
                 _iso_once(fn.mft_modified, times)) if fn else (None, None, None, None))
            flags = entry.flags
            flags = sys.intern(flags) if isinstance(flags, str) else flags
            entry_id = entry.entry_id

            data = {
                "entry_id": entry_id,
                "sequence": entry.sequence,
                "full_path": paths[entry_id],
                **({"volume": volume} if volume else {}),
                **({"extension_of": entry.base_entry_id} if entry.base_entry_id else {}),
                "is_directory": _is_directory(flags),
                "is_deleted": _is_deleted(flags),
                "flags_raw": flags,
                "file_size": entry.file_size,
                "si_created": si_created,
                "si_modified": si_modified,
                "si_accessed": si_accessed,
                "si_mft_modified": si_mft_modified,
                "fn_created": fn_created,
                "fn_modified": fn_modified,
                "fn_accessed": fn_accessed,
                "fn_mft_modified": fn_mft_modified,
                "source_macb": macb,
            }
            if entry_id in hard_links:
                data["hard_links"] = hard_links[entry_id]
            if entry_id in ads_by_owner:
                data["ads"] = ads_by_owner[entry_id]
            stats["entries_parsed"] += 1
            yield {
                "timestamp": si_created or fn_created,
                "timestamp_desc": "Creation Time" if (si_created or fn_created) else None,
                "kind": "event",
                "artifact_type": "mft_entry",
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": data,
            }
    except Exception as exc:  # noqa: BLE001
        log.warning("Error while iterating MFT entries in %s: %s: %s", mft_path, type(exc).__name__, exc)
    finally:
        fh.close()
        gc.unfreeze()
    stats["ok"] = True


def _long_paths(info: "_Index", names_by_entry: dict) -> int:
    """Replace the DOS 8.3 names in each full_path with long ones, keeping the library's path otherwise.
    The library (0.7.0) falls back to a DOS name when an entry has no Win32 name in its own record; its master
    prefers Win32, then POSIX, then DOS (best_name_of, src/entry.rs). Names in extension records count here.
    `info.paths` replaced."""
    fixed: dict[int, Optional[str]] = {}
    by_path, name_parent, dos_name = info.paths, info.name_parent, info.dos

    def resolve(entry_id: int) -> Optional[str]:
        if entry_id in fixed:
            return fixed[entry_id]
        path = by_path[entry_id]
        if not path:
            fixed[entry_id] = path
            return path
        prefix, _, last = path.rpartition("/")
        parent_id = name_parent[entry_id]
        parent_id, dos = (parent_id, bool(dos_name[entry_id])) if parent_id >= 0 else (None, False)
        names = names_by_entry.get(entry_id, [])
        # A name can be in several folders: the parent is the one whose path the library's ends in
        parents = [parent_id] + [n[0] for n in names if n[2] == last]
        parent_id = next((p for p in parents if p in by_path and by_path[p] == prefix), None)
        if dos and names:
            same = [n for n in names if n[0] == parent_id] or names
            best = next((n for n in same if n[3]), same[0])
            last = best[2]
            if best[0] != parent_id:
                parent_id = best[0] if best[0] in by_path else None
                prefix = by_path[parent_id] if parent_id is not None else prefix
        if prefix and parent_id is not None:
            prefix = resolve(parent_id)
        new = f"{prefix}/{last}" if prefix else last
        fixed[entry_id] = path if new == path else new  # the library's own string when unchanged
        return fixed[entry_id]

    changed = 0
    for entry_id, path in by_path.items():
        if resolve(entry_id) != path:
            changed += 1
    for entry_id, path in fixed.items():
        by_path[entry_id] = path
    return changed


def run(
    mft_path: Path,
    computer_name: Optional[str] = None,
    source_macb_lookup: Optional[dict] = None,
    evidence_paths: Optional[dict] = None,
    volume: Optional[str] = None,
) -> tuple[list[dict], dict]:
    macb = (source_macb_lookup or {}).get(str(mft_path))
    # The records hold no reference cycles: the collector's full passes over millions of them freed nothing
    # and grew with the file.
    collecting = gc.isenabled()
    gc.disable()
    try:
        return parse_file(mft_path, computer_name=computer_name, source_macb=macb, evidence_paths=evidence_paths,
                          volume=volume)
    finally:
        if collecting:
            gc.enable()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _write_jsonl(records, out) -> None:
    for rec in records:
        out.write(json.dumps(rec) + "\n")


def _write_json(records: list[dict], out) -> None:
    json.dump(records, out, indent=2)
    out.write("\n")


def _write_csv(records: list[dict], out) -> None:
    """Envelope fields, then every data key in first-seen order."""
    envelope_fields = ["timestamp", "timestamp_desc", "kind", "artifact_type", "computer_name", "user", "source_tool", "source_path"]
    data_keys: list[str] = []
    for rec in records:
        for key in rec.get("data", {}):
            if key not in data_keys:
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
    parser = argparse.ArgumentParser(description="Parse $MFT using the mft (omerbenamram) library.")
    parser.add_argument("mft_file", type=Path, help="Path to an extracted $MFT file.")
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None, help="Output path (default: stdout).")
    parser.add_argument("--comp-name", default=None, help="Optional computer name to stamp on every record.")
    parser.add_argument("--volume", default=None, help="Drive letter (E:) of a volume other than the Windows one.")
    parser.add_argument(
        "--csv-output", type=Path, default=None,
        help="Also write CSV to this path from the SAME parse (a real $MFT takes minutes to parse; "
             "this avoids parsing it a second time just for CSV).",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    volume = args.volume.strip().rstrip("\\").upper() if args.volume else None
    if volume and not re.fullmatch(r"[A-Z]:", volume):
        parser.error("--volume takes a drive letter, e.g. E:")
    stats = new_stats()
    records = iter_file(args.mft_file, computer_name=args.comp_name, volume=volume, stats=stats)
    if args.format != "jsonl" or args.csv_output:  # json, csv: every record first
        records = list(records)
    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()
    if args.csv_output:
        with open(args.csv_output, "w", newline="") as csv_out:
            _write_csv(records, csv_out)

    problems = []
    if not stats["ok"]:
        problems.append("$MFT could not be parsed")
    if stats["entries_failed"]:
        problems.append(f"{stats['entries_failed']} $MFT entries could not be parsed")
    if stats["attributes_failed"]:
        problems.append(f"{stats['attributes_failed']} $MFT attributes could not be parsed")
    _summarize(stats["entries_parsed"], problems, args.output or "stdout", args.csv_output)
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
