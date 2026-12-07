#!/usr/bin/env python3
r"""
pdb_symbols_parser.py
=====================
The debug symbol (.pdb) files MemProcFS and Volatility 3 download for a
Windows image, read from the image's own binaries: one record per binary,
with the Microsoft Symbol Server URL, the folder MemProcFS looks in and the
file Volatility 3 looks for, so the files can be fetched on a connected
machine for an air-gapped one.

Which binaries, and the folder/ID MemProcFS uses, are from MemProcFS 5.19's
source: vmm/pdb.c (PDB_LoadEnsure_DoWork: Symbols/<pdb>/<GUID><age>/<pdb>,
the age as a decimal number; the Linux build's folder is "Symbols" beside
vmm.so, /tmp when that isn't writable), vmm/pdb.h (the kernel, tcpip,
ntdll, WoW64 ntdll and dnsrslvr handles), vmmwinsvc.c (services.exe),
m_sys_syscall.c (win32k.sys), and info.db's pdb table (the same six names
besides win32k). The URL uses the symbol store's ID (age in hex, as
symstore and MemProcFS's infodb.c write it); the two IDs differ only when
the age is 10 or more.

Volatility 3 (2.28, framework/symbols/windows/pdbutil.py, pdbconv.py,
constants SYMBOL_BASEPATHS) reads no .pdb itself: pdbconv.py converts one
to <symbols>/windows/<pdb>/<GUID>-<age>.json.xz (age in decimal). It needs
the kernel's, tcpip's (windows.netstat) and cryptdll's
(windows.malware.skeleton_key_check); windows.pe_symbols uses any module's.

PE layout (debug data directory, IMAGE_DEBUG_DIRECTORY, the RSDS CodeView
record) from Microsoft's PE format documentation, checked against pefile.

Usage:
    pdb_symbols_parser.py <Windows folder or the volume root holding it> -o out.jsonl
        [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("pdb_symbols_parser")
SOURCE_TOOL = "pdb_symbols_parser.py"
SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"

# (path under the Windows folder, what MemProcFS uses its symbols for, what Volatility 3 does)
BINARIES = [
    (("System32", "ntoskrnl.exe"), "the kernel: processes, kernel objects, most of MemProcFS", "every Windows plugin"),
    (("System32", "ntkrnlpa.exe"), "the kernel (32-bit PAE)", "every Windows plugin"),
    (("System32", "ntdll.dll"), "heaps, unloaded modules, FindEvil thread and APC checks",
     "symbol names in windows.pe_symbols and the plugins built on it (etwpatch, unhooked_system_calls, thrdscan, ...)"),
    (("SysWOW64", "ntdll.dll"), "heaps of 32-bit (WoW64) processes", None),
    (("System32", "drivers", "tcpip.sys"), "network connections", "windows.netstat"),
    (("System32", "dnsrslvr.dll"), "the DNS cache", None),
    (("System32", "services.exe"), "the service list", None),
    (("System32", "win32k.sys"), "the win32k system call table", None),
    (("System32", "cryptdll.dll"), None, "windows.malware.skeleton_key_check"),
]
CODEVIEW = 2
RSDS = b"RSDS"
MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x1C4: "arm"}


def _child(folder, name: str):
    """A file or folder by name, any case (a mounted NTFS volume is case-sensitive)."""
    exact = folder / name
    if exact.exists():
        return exact
    try:
        for p in folder.iterdir():
            if p.name.lower() == name.lower():
                return p
    except OSError:
        pass
    return None


def find_windows(root):
    """The Windows folder: root itself (it holds System32) or root/Windows."""
    if _child(root, "System32") is not None:
        return root
    win = _child(root, "Windows")
    return win if win is not None and _child(win, "System32") is not None else None


def codeview(fh) -> Optional[dict]:
    """The RSDS CodeView record and header fields of a PE file, or None; ValueError when it isn't one."""
    def read(offset: int, size: int) -> bytes:
        fh.seek(offset)
        return fh.read(size)

    dos = read(0, 64)
    if len(dos) < 64 or dos[:2] != b"MZ":
        raise ValueError("not a PE file")
    pe = struct.unpack_from("<I", dos, 0x3C)[0]
    coff = read(pe, 24)
    if len(coff) < 24 or coff[:4] != b"PE\0\0":
        return None
    machine, sections, timestamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", coff, 4)
    opt = read(pe + 24, opt_size)
    if len(opt) < 2:
        return None
    magic = struct.unpack_from("<H", opt, 0)[0]
    if magic == 0x10B:
        dirs_at = 96
    elif magic == 0x20B:
        dirs_at = 112
    else:
        return None
    size_of_image = struct.unpack_from("<I", opt, 56)[0] if len(opt) >= 60 else None
    count = struct.unpack_from("<I", opt, dirs_at - 4)[0] if len(opt) >= dirs_at else 0
    if count <= 6 or len(opt) < dirs_at + 7 * 8:
        return None
    debug_rva, debug_size = struct.unpack_from("<II", opt, dirs_at + 6 * 8)
    if not debug_rva or not debug_size:
        return None
    table = read(pe + 24 + opt_size, sections * 40)
    offset = None
    for i in range(len(table) // 40):
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", table, i * 40 + 8)
        if va <= debug_rva < va + max(vsize, raw_size):
            offset = debug_rva - va + raw_ptr
            break
    if offset is None:
        return None
    entries = read(offset, min(debug_size, 28 * 64))
    for i in range(len(entries) // 28):
        _, _, _, _, kind, data_size, _, data_ptr = struct.unpack_from("<IIHHIIII", entries, i * 28)
        if kind != CODEVIEW or data_size < 25:
            continue
        cv = read(data_ptr, min(data_size, 24 + 520))
        if cv[:4] != RSDS:
            continue
        guid = uuid.UUID(bytes_le=cv[4:20])
        age = struct.unpack_from("<I", cv, 20)[0]
        path = cv[24:].split(b"\0", 1)[0].decode("utf-8", "replace")
        return {"pdb_path": path, "guid": guid, "age": age, "machine": MACHINES.get(machine, hex(machine)),
                "pe_timestamp": timestamp, "size_of_image": size_of_image}
    return None


def _iso(seconds) -> Optional[str]:
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def run(root, computer_name: Optional[str] = None) -> tuple[list[dict], dict]:
    stats = {"ok": False, "windows_dir": None, "binaries_found": 0, "no_codeview": [], "not_pe": [], "unreadable": [],
             "kernel_found": False}
    windows = find_windows(root)
    if windows is None:
        return [], stats
    stats["windows_dir"] = str(windows)
    stats["ok"] = True
    records = []
    for parts, memprocfs_use, volatility_use in BINARIES:
        path = windows
        for part in parts:
            path = _child(path, part) if path is not None else None
        if path is None or not path.is_file():
            continue
        stats["binaries_found"] += 1
        rel = "\\".join(("Windows",) + parts)
        try:
            with path.open("rb") as fh:
                cv = codeview(fh)
            mtime = path.stat().st_mtime
        except OSError as exc:
            stats["unreadable"].append(f"{rel}: {exc}")
            continue
        except ValueError:
            stats["not_pe"].append(rel)
            continue
        if cv is None:
            stats["no_codeview"].append(rel)
            continue
        pdb = cv["pdb_path"].replace("/", "\\").rsplit("\\", 1)[-1]
        g = cv["guid"].hex.upper()
        pdb_id = f"{g}{cv['age']}"
        store_id = f"{g}{cv['age']:X}"
        if parts[-1].startswith("nt") and parts[-1].endswith(".exe"):
            stats["kernel_found"] = True
        ts = _iso(mtime)
        records.append({
            "timestamp": ts, "timestamp_desc": "Content Modification Time" if ts else None, "kind": "config",
            "artifact_type": "pdb_symbol", "computer_name": computer_name, "user": None,
            "source_tool": SOURCE_TOOL, "source_path": rel,
            "data": {
                "binary": rel, "pdb_name": pdb, "pdb_path": cv["pdb_path"], "guid": str(cv["guid"]).upper(),
                "age": cv["age"], "pdb_id": pdb_id, "symstore_id": store_id,
                "url": f"{SYMBOL_SERVER}/{pdb}/{store_id}/{pdb}",
                "memprocfs_path": f"Symbols/{pdb}/{pdb_id}/{pdb}",
                "volatility_path": f"symbols/windows/{pdb}/{g}-{cv['age']}.json.xz",
                "machine": cv["machine"], "pe_timestamp": _iso(cv["pe_timestamp"]), "size_of_image": cv["size_of_image"],
                "memprocfs_use": memprocfs_use, "volatility_use": volatility_use,
            },
        })
    return records, stats


def _write_jsonl(records: list[dict], out) -> None:
    for rec in records:
        out.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _write_json(records: list[dict], out) -> None:
    json.dump(records, out, ensure_ascii=False, indent=2)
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
    parser = argparse.ArgumentParser(description="The debug symbol (.pdb) files MemProcFS and Volatility 3 need for a "
                                                 "Windows image, with their Microsoft Symbol Server URLs.")
    parser.add_argument("windows_dir", type=Path, help="the Windows folder, or the volume root holding it")
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.windows_dir, computer_name=args.comp_name)

    out = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append(f"no Windows folder (with System32) at {args.windows_dir}")
    elif not stats["kernel_found"] and records:
        problems.append("no kernel (ntoskrnl.exe) with a PDB record: MemProcFS's most important symbols are missing")
    elif not stats["kernel_found"]:
        # A triage collection (KAPE, CyLR) holds no system binaries: nothing to list, and nothing wrong
        print(f"{Path(sys.argv[0]).name}: no system binaries in this source (a triage collection?)", file=sys.stderr)
    problems += [f"{p}: no PDB (CodeView RSDS) record" for p in stats["no_codeview"]]
    problems += [f"{p}: not a PE file (zero-filled or replaced in this image?)" for p in stats["not_pe"]]
    problems += [f"unreadable: {p}" for p in stats["unreadable"]]
    _summarize(len(records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()
