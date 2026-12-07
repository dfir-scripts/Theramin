#!/usr/bin/env python3
r"""
dns_server_parser.py
======================
Windows DNS Server settings and its debug log:

  - SYSTEM ControlSet00N\Services\DNS\Parameters: every value as written
    (Forwarders, ListenAddresses, LogLevel, LogFilePath, ...), including
    ServerLevelPluginDll -- a DLL the DNS service (running as SYSTEM on a
    domain controller) loads at start, set by `dnscmd /config
    /serverlevelplugindll`.
  - The debug log: LogFilePath, else %SystemRoot%\System32\dns\dns.log
    (Microsoft's default). Its size, modified time, the creation line it
    starts with and its first and last entries, as written: the times are
    the server's local time in its own date format. The entries themselves
    aren't parsed (a full log is up to LogFileMaxSize, 500 MB by default).
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("dns_server_parser")
SOURCE_TOOL = "dns_server_parser.py"
_DEFAULT_LOG = r"%SystemRoot%\System32\dns\dns.log"
_ENTRY = re.compile(r"^\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}\s")
_HEAD_BYTES = 64 * 1024
_TAIL_BYTES = 16 * 1024


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def _json_safe(v):
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    if isinstance(v, list):
        return [_json_safe(x) for x in v]
    return v


def _record(at: str, data: dict, computer_name, source_path: str, timestamp: Optional[str], desc: str) -> dict:
    return {
        "timestamp": timestamp, "timestamp_desc": desc if timestamp else None, "kind": "config",
        "artifact_type": f"dns_server:{at}", "computer_name": computer_name, "user": None,
        "source_tool": SOURCE_TOOL, "source_path": source_path, "data": data,
    }


def read_log(path, macb_lookup: Optional[dict] = None) -> dict:
    """Size, modified time, creation line and first/last entries of a DNS debug log."""
    out: dict = {"found": False}
    macb = (macb_lookup or {}).get(str(path))
    try:
        st = path.stat()
        with path.open("rb") as fh:
            head = fh.read(_HEAD_BYTES)
            if st.st_size > _HEAD_BYTES:
                fh.seek(max(st.st_size - _TAIL_BYTES, 0))
                tail = fh.read()
            else:
                tail = head
    except (OSError, AttributeError):
        return out
    lines = [ln.strip() for ln in head.decode("utf-8", errors="replace").splitlines()]
    entries = [ln for ln in lines if _ENTRY.match(ln)]
    tail_entries = [ln.strip() for ln in tail.decode("utf-8", errors="replace").splitlines() if _ENTRY.match(ln.strip())]
    out.update(found=True, size=st.st_size,
               modified=getattr(macb, "modified", None) if macb is not None else
               datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               creation_line=next((ln for ln in lines if ln.lower().startswith("dns server log file creation")), None),
               first_entry=entries[0] if entries else None, last_entry=tail_entries[-1] if tail_entries else None)
    return out


def _log_path(written: str, volume_root, system_drive: str):
    """The log file under volume_root when it's on the Windows volume; None otherwise."""
    path = re.sub(r"(?i)%(systemroot|windir)%", system_drive + r"\\Windows", written)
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
    return p


def run(system_hive=None, volume_root=None, computer_name: Optional[str] = None, system_drive: str = "C:",
        evidence_paths: Optional[dict] = None, source_macb_lookup: Optional[dict] = None) -> tuple[list[dict], dict]:
    stats: dict = {"ok": False, "dns_server": False}
    if system_hive is None:
        return [], stats
    source_path = (evidence_paths or {}).get(str(system_hive), str(system_hive))
    try:
        registry = Registry.Registry(system_hive.open("rb"))
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not open %s: %s: %s", system_hive, type(exc).__name__, exc)
        return [], stats
    stats["ok"] = True
    try:
        current = registry.open("Select").value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return [], stats
    key_path = f"ControlSet{current:03d}\\Services\\DNS\\Parameters"
    try:
        key = registry.open(key_path)
    except Registry.RegistryKeyNotFoundException:
        return [], stats
    stats["dns_server"] = True
    t = _key_time(key)
    values = {}
    for v in key.values():
        try:
            values[v.name()] = _json_safe(v.value())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read %s\\%s: %s", key_path, v.name(), exc)
    records = [_record("parameters", {"key_path": key_path, "key_last_write_time": t, "values": values,
                                      "server_level_plugin_dll": values.get("ServerLevelPluginDll") or None},
                       computer_name, source_path, t, "Key Last Written")]
    written = values.get("LogFilePath") or _DEFAULT_LOG
    found = _log_path(written, volume_root, system_drive)
    info = read_log(found, source_macb_lookup) if found is not None else {"found": False}
    log_source = ((evidence_paths or {}).get(str(found)) or "/" + "/".join(found.relative_to(volume_root).parts)
                  if found is not None else source_path)
    records.append(_record("debug_log", {"log_path_as_written": written, "configured": "LogFilePath" in values,
                                         "log_level": values.get("LogLevel"), **info},
                           computer_name, log_source, info.get("modified"), "Content Modification Time"))
    stats["debug_log_found"] = info["found"]
    stats["plugin_dll"] = bool(values.get("ServerLevelPluginDll"))
    return records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Windows DNS Server settings (SYSTEM) and its debug log.")
    parser.add_argument("system_hive", type=Path)
    parser.add_argument("--volume-root", type=Path, default=None, help="The Windows volume's root, to find the debug log")
    parser.add_argument("--system-drive", default="C:")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.system_hive, args.volume_root, computer_name=args.comp_name, system_drive=args.system_drive)
    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()
    problems = [] if stats["ok"] else [f"SYSTEM hive could not be parsed: {args.system_hive}"]
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
