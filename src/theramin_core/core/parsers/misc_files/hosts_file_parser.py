#!/usr/bin/env python3
r"""
hosts_file_parser.py
======================
The Windows hosts file and the folder Windows reads it from:

  - SYSTEM ControlSet00N\Services\Tcpip\Parameters\DataBasePath: the folder
    the TCP/IP stack takes hosts, networks, protocol and services from
    (%SystemRoot%\System32\drivers\etc unless changed). Pointing it at
    another folder swaps the hosts file without touching the usual one.
  - Every file in that folder, and in the default one, named hosts or
    hosts.<anything> (hosts.ics, which Internet Connection Sharing writes;
    hosts.bak and the like, left by tools that edit it): the file's size,
    modified time, SHA-256 and text (first 64 KB), and one record per
    name it maps.

FORMAT: the file's own header, as Windows ships it: "The IP address should
be placed in the first column followed by the corresponding host name. The
IP address and the host name should be separated by at least one space.
... comments ... may be inserted on individual lines or following the
machine name denoted by a '#' symbol." A line may name several hosts; each
is a record (the first is the line's name, the rest aliases). Windows ships
it with every line commented, localhost included ("localhost name
resolution is handled within DNS itself"), so every mapping in it was added.

ENCODING: ANSI text. Decoded as UTF-8 when it is (a BOM, or valid UTF-8),
UTF-16 with a BOM, else cp1252.

Times: the file's modified time as the file system gives it (a collection
that doesn't keep times gives the copy's). The entries have none of their
own: their timestamp is null.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("hosts_file_parser")
SOURCE_TOOL = "hosts_file_parser.py"
DEFAULT_FOLDER = r"%SystemRoot%\System32\drivers\etc"
_TEXT_BYTES = 64 * 1024
_MAX_BYTES = 64 * 1024 * 1024  # a hosts blocklist runs to a few MB; anything past this isn't read
_NAME = re.compile(r"^hosts(\..+)?$", re.IGNORECASE)
_LOCALHOST = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
# Names an entry pointing elsewhere can cut off from updates or security tools: a name match only, shown as a note.
_SECURITY_NAMES = re.compile(
    r"(windowsupdate|update\.microsoft|microsoft\.com|msftncsi|msftconnecttest|live\.com|office\.com|office365|"
    r"defender|smartscreen|wdcp|symantec|norton|mcafee|kaspersky|eset|sophos|avast|avg\.com|bitdefender|trendmicro|"
    r"malwarebytes|crowdstrike|sentinelone|carbonblack|cylance|f-secure|virustotal|clamav)", re.IGNORECASE)


def _record(at: str, data: dict, computer_name, source_path: str, timestamp: Optional[str] = None,
            desc: Optional[str] = None) -> dict:
    return {
        "timestamp": timestamp, "timestamp_desc": desc if timestamp else None, "kind": "config",
        "artifact_type": f"hosts_file:{at}", "computer_name": computer_name, "user": None,
        "source_tool": SOURCE_TOOL, "source_path": source_path, "data": data,
    }


def decode(raw: bytes) -> tuple[str, str]:
    """(text, encoding)."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace"), "utf-8-sig"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace"), "utf-16"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace"), "cp1252"


def address_kind(ip: str) -> Optional[str]:
    """loopback, unspecified (0.0.0.0, ::), private, link-local, public; None when it isn't an address."""
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return None
    if a.is_loopback:
        return "loopback"
    if a.is_unspecified:
        return "unspecified"
    if a.is_link_local:
        return "link-local"
    if a.is_private:
        return "private"
    return "public"


def parse_lines(text: str) -> tuple[list[dict], dict]:
    """Every mapping: {line, ip, hostname, alias, comment, address_kind, notes}; and the line counts."""
    entries, counts = [], {"lines": 0, "comment_lines": 0, "blank_lines": 0, "mapping_lines": 0, "other_lines": 0}
    for n, line in enumerate(text.splitlines(), 1):
        counts["lines"] += 1
        body, _, comment = line.partition("#")
        fields = body.split()
        if not fields:
            counts["comment_lines" if comment or line.strip().startswith("#") else "blank_lines"] += 1
            continue
        kind = address_kind(fields[0])
        if kind is None or len(fields) < 2:
            counts["other_lines"] += 1
            entries.append({"line": n, "ip": fields[0], "hostname": " ".join(fields[1:]) or None, "alias": False,
                            "comment": comment.strip() or None, "address_kind": kind, "text": line.strip(),
                            "notes": ["not a mapping (Windows ignores the line)"]})
            continue
        counts["mapping_lines"] += 1
        for i, name in enumerate(fields[1:]):
            notes = []
            lname = name.lower().rstrip(".")
            if lname in _LOCALHOST and kind == "loopback":
                notes.append("localhost")
            elif kind in ("loopback", "unspecified"):
                notes.append("blocks the name (points at this machine)")
            else:
                notes.append(f"redirects to a {kind} address")
            if _SECURITY_NAMES.search(lname) and "localhost" not in notes:
                notes.append("security or update site")
            entries.append({"line": n, "ip": fields[0], "hostname": name, "alias": i > 0, "comment": comment.strip() or None,
                            "address_kind": kind, "text": line.strip(), "notes": notes})
    return entries, counts


def _expand(written: str, system_drive: str) -> str:
    return re.sub(r"(?i)%(systemroot|windir)%", lambda _: system_drive + r"\Windows", written)


def find_folder(written: str, volume_root: Optional[Path], system_drive: str = "C:") -> Optional[Path]:
    """The folder a Windows path names, under volume_root (case-insensitive); None when it isn't on that volume."""
    path = _expand(written, system_drive)
    m = re.match(r"^([A-Za-z]):\\(.*)$", path)
    if not m or volume_root is None or m.group(1).upper() + ":" != system_drive.upper():
        return None
    p = volume_root
    for part in m.group(2).split("\\"):
        if not part:
            continue
        try:
            match = next((c for c in p.iterdir() if c.name.lower() == part.lower()), None)
        except OSError:
            return None
        if match is None:
            return None
        p = match
    return p if p.is_dir() else None


def database_path(system_hive: Path) -> Optional[dict]:
    """{"value", "key_path", "key_last_write_time"} of Tcpip\\Parameters\\DataBasePath; value None when unset;
    None when the hive can't be read."""
    try:
        from Registry import Registry
    except ImportError:
        sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")
    try:
        registry = Registry.Registry(system_hive.open("rb"))
        current = registry.open("Select").value("Current").value()
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read %s: %s: %s", system_hive, type(exc).__name__, exc)
        return None
    key_path = f"ControlSet{current:03d}\\Services\\Tcpip\\Parameters"
    try:
        key = registry.open(key_path)
    except Registry.RegistryKeyNotFoundException:
        return {"value": None, "key_path": key_path, "key_last_write_time": None}
    try:
        t = key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        t = None
    try:
        value = key.value("DataBasePath").value()
    except Registry.RegistryValueNotFoundException:
        value = None
    return {"value": value if isinstance(value, str) else None, "key_path": key_path, "key_last_write_time": t}


def _windows_path(path: Path, volume_root: Optional[Path], system_drive: str) -> str:
    try:
        return system_drive + "\\" + "\\".join(path.relative_to(volume_root).parts)
    except (ValueError, TypeError):
        return str(path)


def read_file(path: Path) -> Optional[dict]:
    try:
        st = path.stat()
        with path.open("rb") as fh:
            raw = fh.read(_MAX_BYTES)
    except OSError as exc:
        log.warning("Could not read %s: %s", path, exc)
        return None
    text, encoding = decode(raw)
    return {"size": st.st_size, "modified": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sha256": hashlib.sha256(raw).hexdigest() if st.st_size <= _MAX_BYTES else None, "encoding": encoding,
            "text": text[:_TEXT_BYTES], "text_truncated": len(text) > _TEXT_BYTES, "read_truncated": st.st_size > _MAX_BYTES,
            "_text": text}


def run(volume_root: Optional[Path] = None, system_hive: Optional[Path] = None, folders: Optional[list[Path]] = None,
        computer_name: Optional[str] = None, system_drive: str = "C:") -> tuple[list[dict], dict]:
    """volume_root: the Windows volume (the default folder and DataBasePath are found under it);
    folders: more folders to read (a copied etc folder); system_hive: for DataBasePath."""
    records: list[dict] = []
    stats = {"ok": True, "files": 0, "entries": 0, "database_path_changed": False}
    db = database_path(system_hive) if system_hive is not None else None
    written = (db or {}).get("value") or DEFAULT_FOLDER
    changed = _expand(written, system_drive).rstrip("\\").lower() != _expand(DEFAULT_FOLDER, system_drive).lower()
    active_folder = find_folder(written, volume_root, system_drive)
    if db is not None:
        stats["database_path_changed"] = changed
        records.append(_record("database_path", {**db, "value_as_used": written, "default": DEFAULT_FOLDER, "changed": changed,
                                                 "folder_found": active_folder is not None,
                                                 "folder": _windows_path(active_folder, volume_root, system_drive) if active_folder else None},
                               computer_name, str(system_hive), db.get("key_last_write_time"), "Key Last Written"))
    candidates = [f for f in (active_folder, find_folder(DEFAULT_FOLDER, volume_root, system_drive)) if f is not None]
    candidates += [f for f in folders or [] if f.is_dir()]
    seen = set()
    for folder in candidates:
        try:
            files = sorted(c for c in folder.iterdir() if c.is_file() and _NAME.match(c.name))
        except OSError as exc:
            log.warning("Could not list %s: %s", folder, exc)
            continue
        for f in files:
            if f.resolve() in seen:
                continue
            seen.add(f.resolve())
            info = read_file(f)
            if info is None:
                continue
            text = info.pop("_text")
            entries, counts = parse_lines(text)
            active = active_folder is not None and folder == active_folder and f.name.lower() == "hosts"
            win = _windows_path(f, volume_root, system_drive)
            mapped = [e for e in entries if e["hostname"] and "localhost" not in e["notes"] and e["address_kind"]]
            records.append(_record("file", {"path": win, "name": f.name, "active": active, **info, **counts,
                                            "entries": len(mapped), "localhost_entries": sum("localhost" in e["notes"] for e in entries)},
                                   computer_name, str(f), info["modified"], "Content Modification Time"))
            for e in entries:
                records.append(_record("entry", {"path": win, "file": f.name, "active": active, **e}, computer_name, str(f)))
            stats["files"] += 1
            stats["entries"] += len(entries)
    return records, stats


def main() -> None:
    parser = argparse.ArgumentParser(description="The Windows hosts file (and SYSTEM's Tcpip DataBasePath, the folder it is read from).")
    parser.add_argument("--volume-root", type=Path, default=None, help="The Windows volume's root")
    parser.add_argument("--system-hive", type=Path, default=None, help="SYSTEM, for Tcpip\\Parameters\\DataBasePath")
    parser.add_argument("--folder", type=Path, action="append", default=[], help="Another folder to read hosts files from")
    parser.add_argument("--system-drive", default="C:")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.volume_root, args.system_hive, args.folder, computer_name=args.comp_name, system_drive=args.system_drive)
    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()
    name = Path(sys.argv[0]).name
    where = args.output or "stdout"
    if stats["database_path_changed"]:
        log.warning("Tcpip\\Parameters\\DataBasePath is not the default: %s", records[0]["data"]["value"])
    print(f"{name}: {stats['files']} file(s), {stats['entries']} entries -> {where}" if stats["files"]
          else f"{name}: no hosts file found -> {where}", file=sys.stderr)


if __name__ == "__main__":
    main()
