#!/usr/bin/env python3
r"""
memprocfs_parser.py
===================
MemProcFS's forensic JSON export of a memory image (M:\forensic\json:
general.json, timeline.json, registry.json) as records:

  - general.json: the system, processes, FindEvil findings, network
    connections, the DNS cache, services, scheduled tasks, drivers,
    modules (with their version and PDB info) and unloaded modules,
    prefetch, and the named handles of the object types in HANDLE_TYPES.
    Bulk types (the other handles, threads, page tables, VADs, heaps,
    Amcache, kernel objects, ...) only when named with --types.
  - timeline.json: one record per entry (--no-timeline to leave it out).
  - registry.json: keys and values from the hives in memory (--registry).

Formats read from MemProcFS 5.19's source (vmm/fc.c FcJson_Callback_EntryAdd,
the modules' *_FcLogJSON and timeline functions, m_fc_json.c, m_fc_registry.c):
desc2 values are written as key:[value] without escaping, so a value ends
where the next key begins; service and task text is cut at 259 characters.
timeline.json is built on the fly from fixed-length lines and read in pieces,
so a copied file can hold broken lines: they are counted, not guessed at.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import time
from pathlib import Path
from typing import Iterable, Optional

log = logging.getLogger("memprocfs_parser")
SOURCE_TOOL = "memprocfs_parser.py"

CORE_TYPES = {"systeminformation", "process", "evil", "net", "netdns", "service", "shtask", "driver", "module",
              "module-codeview", "module-versioninfo", "unloadedmodule", "prefetch"}

# Handles kept by default: named objects of these types (m_proc_handle.c; text from vmmwin.c: "PID n - name" for a
# process, "[hive:cell] path" for a key). The rest (threads, events, ETW registrations, ...) only with --types handle.
HANDLE_TYPES = {"File", "Key", "Mutant", "Process", "Section"}
_KEY_TEXT = re.compile(r"^\[([0-9a-f]+):([0-9a-f]+)\]\s*(.*)$")
_PROCESS_TEXT = re.compile(r"^PID (\d+) - (.*)$")

# desc2 keys, in the order MemProcFS writes them.
PROCESS_KEYS = ["flags", "user", "upath", "cmd", "createtime", "exittime", "integrity"]
SYSINFO_KEYS = ["architecture", "version", "time-boot", "time-current", "timezone"]
NET_KEYS = ["proc", "time", "path"]
DNS_KEYS = ["type", "ttl", "flags", "data"]
SERVICE_KEYS = ["start", "state", "type", "user", "image", "path"]
TASK_KEYS = ["user", "cmd", "param"]
DRIVER_KEYS = ["svc", "path"]
PREFETCH_KEYS = ["run_count", "file", "run_times"]
VERSION_KEYS = ["CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright", "OriginalFilename",
                "ProductName", "ProductVersion"]
CODEVIEW_KEYS = ["AGE", "GUID", "PDB"]
# FindEvil's MEMORY_RANGE text: PTE/VAD columns (fc.c/m_evil_*.c), kept as written.

# Timeline type -> action -> what the time is (MemProcFS reuses its action names per type).
TIMELINE_DESC = {
    "NTFS": {"CRE": "Creation Time", "MOD": "Content Modification Time", "RD": "Last Access Time"},
    "REG": {"MOD": "Key Last Written"},
    "PROC": {"CRE": "Creation Time", "DEL": "Exit Time"},
    "THREAD": {"CRE": "Creation Time", "DEL": "Exit Time"},
    "EVTX": {"---": "Content Modification Time"},
    "Net": {"CRE": "Creation Time"},
    "KObj": {"CRE": "Creation Time"},
    "ShTask": {"MOD": "Key Last Written", "CRE": "Creation Time", "RD": "Last Time Executed", "DEL": "End Time"},
    "AMCA": {"MOD": "Key Last Written"},
    "PREF": {"CRE": "Last Time Executed"},
    "WEB": {"CRE": "Creation Time", "RD": "Last Visited Time"},
}
# What num and hex hold, per timeline type.
TIMELINE_FIELDS = {"NTFS": ("file_size", "physical_address"), "PROC": ("ppid", "eprocess"), "THREAD": ("tid", "ethread"),
                   "EVTX": ("event_id", "record_id"), "Net": (None, "object"), "KObj": (None, "object"),
                   "AMCA": ("amcache_index", "data")}
TIMELINE_ACTIONS = {"CRE", "MOD", "RD", "DEL", "---"}
_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) UTC$")
_NO_TIME = ("1601-01-01", "1970-01-01")


def _time(text: Optional[str]) -> Optional[str]:
    """MemProcFS's "YYYY-MM-DD HH:MM:SS UTC" as ISO 8601; "***" and the 1601/1970 epochs are no time."""
    m = _TIME.match((text or "").strip())
    if not m or m.group(1) in _NO_TIME:
        return None
    return f"{m.group(1)}T{m.group(2)}Z"


def _json_time(text: Optional[str]) -> Optional[str]:
    t = (text or "").strip()
    return None if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", t) or t[:10] in _NO_TIME else t


def fields(text: Optional[str], keys: list[str], sep: str = ":") -> tuple[dict, bool]:
    """key:[value] pairs in MemProcFS's order. Values aren't escaped: each ends where the next key begins.
    Keys may be missing (exittime, integrity). Returns (values, truncated): truncated when the last value has no
    closing bracket (text cut at the writer's buffer)."""
    text = text or ""
    found = []
    pos = 0
    for k in keys:
        tag = f"{k}{sep}["
        i = text.find(tag, pos)
        if i < 0:
            continue
        found.append((k, i, i + len(tag)))
        pos = i + len(tag)
    out: dict = {}
    truncated = False
    for n, (k, _i, start) in enumerate(found):
        if n + 1 < len(found):
            raw = text[start:found[n + 1][1]].rstrip(" ,")
            out[k] = raw[:-1] if raw.endswith("]") else raw
        else:
            raw = text[start:].rstrip()
            if raw.endswith("]"):
                out[k] = raw[:-1]
            else:
                out[k], truncated = raw, True
    return out, truncated


def _none(v: Optional[str]) -> Optional[str]:
    v = (v or "").strip()
    return None if v in ("", "---", "***") else v


def _int(v) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _rec(artifact_type: str, data: dict, computer_name, timestamp=None, desc=None, kind="config", source_path=None,
         user=None) -> dict:
    return {"timestamp": timestamp, "timestamp_desc": desc if timestamp else None, "kind": kind,
            "artifact_type": artifact_type, "computer_name": computer_name, "user": user, "source_tool": SOURCE_TOOL,
            "source_path": source_path, "data": data}


def _proc(r: dict) -> dict:
    return {"pid": r.get("pid"), "process": r.get("proc")}


def general_record(r: dict, computer_name, path: str) -> Optional[dict]:
    """One general.json line as a record (None for a type this doesn't shape: see raw_record)."""
    t = r.get("type")
    desc, desc2 = r.get("desc"), r.get("desc2")
    if t == "process":
        f, cut = fields(desc2, PROCESS_KEYS)
        flags = f.get("flags", "")
        created = _time(f.get("createtime"))
        data = {"pid": r.get("pid"), "ppid": r.get("num", 0), "name": r.get("proc"), "kernel_path": _none(desc),
                "image_path": _none(f.get("upath")), "command_line": _none(f.get("cmd")), "user": _none(f.get("user")),
                "created": created, "exited": _time(f.get("exittime")), "integrity": _none(f.get("integrity")),
                "wow64": "32" in flags, "unlinked": "E" in flags, "terminated": "T" in flags, "user_account": "U" in flags,
                "eprocess": r.get("obj"), "dtb": r.get("hex"), "dtb_user": r.get("hex2"), "truncated": cut}
        return _rec("memory_process", data, computer_name, created, "Creation Time", "event", path, data["user"])
    if t == "evil":
        rec = _rec("memory_findevil", {"finding": desc, "description": _none(desc2), "address": r.get("addr"),
                                       **_proc(r), "index": r.get("i")}, computer_name, source_path=path)
        rec.pop("kind"), rec.pop("timestamp_desc")  # a verdict (MemProcFS's), like the detection checks: no kind yet
        return rec
    if t == "net":
        parts = (desc or "").split()
        proto = parts[0] if parts else ""
        src, dst = (parts[2] if len(parts) > 2 else None), (parts[3] if len(parts) > 3 else None)
        f, _cut = fields(desc2, NET_KEYS)
        created = _time(f.get("time"))
        data = {"protocol": proto[:3] or None, "ip_version": _int(proto[4:]) if proto[3:4] == "v" else None,
                "state": _none(parts[1] if len(parts) > 1 else None), **_endpoint("src", src), **_endpoint("dst", dst),
                "pid": r.get("pid"), "process": _none(f.get("proc")) or r.get("proc"), "process_path": _none(f.get("path")),
                "object": r.get("obj")}
        return _rec("memory_network", data, computer_name, created, "Creation Time", "event", path)
    if t == "netdns":
        f, _cut = fields(desc2, DNS_KEYS)
        return _rec("memory_dns_cache", {"name": desc, "type": _none(f.get("type")), "ttl": _int(f.get("ttl")),
                                         "flags": f.get("flags"), "data": _none(f.get("data")), "object": r.get("obj")},
                    computer_name, source_path=path)
    if t == "service":
        f, cut = fields(desc2, SERVICE_KEYS)
        m = re.match(r"^(.*?) \[(.*)\]$", desc or "")
        name, display = (m.group(1), m.group(2)) if m else (desc, None)
        return _rec("memory_service", {"name": name, "display_name": _none(display), "start": _none(f.get("start")),
                                       "state": _none(f.get("state")), "type": _none(f.get("type")),
                                       "user": _none(f.get("user")), "image_path": _none(f.get("image")),
                                       "path": _none(f.get("path")), "pid": r.get("pid"), "process": r.get("proc"),
                                       "object": r.get("obj"), "truncated": cut}, computer_name, source_path=path)
    if t == "shtask":
        f, cut = fields(desc2, TASK_KEYS)
        return _rec("memory_scheduled_task", {"path": desc, "user": _none(f.get("user")), "command": _none(f.get("cmd")),
                                              "arguments": _none(f.get("param")), "truncated": cut},
                    computer_name, source_path=path)
    if t == "driver":
        f, cut = fields(desc2, DRIVER_KEYS)
        return _rec("memory_driver", {"name": desc, "service": _none(f.get("svc")), "path": _none(f.get("path")),
                                      "start": r.get("addr"), "end": r.get("addr2"), "size": r.get("size"),
                                      "object": r.get("obj"), "truncated": cut}, computer_name, source_path=path)
    if t == "unloadedmodule":
        return _rec("memory_unloaded_module", {"name": desc, **_proc(r), "base": r.get("addr"), "end": r.get("addr2"),
                                               "size": r.get("size"), "wow64": r.get("num") == 32},
                    computer_name, source_path=path)
    if t == "prefetch":
        f, cut = fields(desc2, PREFETCH_KEYS)
        runs = [x for x in (_time(s) for s in re.split(r"\s{2,}", (f.get("run_times") or "").strip())) if x]
        return _rec("memory_prefetch", {"executable": desc, "prefetch_file": _none(f.get("file")),
                                        "run_count": _int(f.get("run_count")), "run_times": runs, "truncated": cut},
                    computer_name, max(runs) if runs else None, "Last Time Executed", "event", path)
    return None


def handle_record(r: dict, computer_name, path: str) -> Optional[dict]:
    """A named handle of a HANDLE_TYPES object (None otherwise)."""
    kind, text = r.get("desc"), r.get("desc2")
    if kind not in HANDLE_TYPES or not text:
        return None
    data = {**_proc(r), "object_type": kind, "name": text, "handle": r.get("hex"), "access": r.get("hex2"),
            "object": r.get("obj")}
    if kind == "Key":
        m = _KEY_TEXT.match(text)
        if m:
            data["name"], data["hive"] = m.group(3) or None, m.group(1)
    elif kind == "Process":
        m = _PROCESS_TEXT.match(text)
        if m:
            data["target_pid"], data["target_name"] = int(m.group(1)), m.group(2)
    return _rec("memory_handle", data, computer_name, source_path=path)


def _endpoint(side: str, text: Optional[str]) -> dict:
    """"1.2.3.4:80", "[::1]:445", "***:0" or "***" (vmmnet.c) as address and port."""
    if not text or text == "***":
        return {f"{side}_ip": None, f"{side}_port": None}
    m = re.match(r"^\[(.*)\]:(\d+)$", text) or re.match(r"^(.*):(\d+)$", text)
    if not m:
        return {f"{side}_ip": text, f"{side}_port": None}
    return {f"{side}_ip": None if m.group(1) == "***" else m.group(1), f"{side}_port": int(m.group(2))}


def system_record(r: dict, computer_name, path: str) -> dict:
    f, _cut = fields(r.get("desc2"), SYSINFO_KEYS)
    captured = _time(f.get("time-current"))
    return _rec("memory_system", {"computer_name": _none(r.get("desc")), "architecture": _none(f.get("architecture")),
                                  "version": _none(f.get("version")), "boot_time": _time(f.get("time-boot")),
                                  "capture_time": captured, "time_zone": _none(f.get("timezone")),
                                  "system_tag": r.get("sys"), "memprocfs_version": r.get("ver"),
                                  "kernel_base": r.get("obj")}, computer_name, captured, "Recorded Time", "config", path)


def find_system(general: Path) -> Optional[dict]:
    """general.json's systeminformation line (written partway through the file), for the computer name."""
    with general.open("rb") as fh:
        for raw in fh:
            if b'"type":"systeminformation"' in raw:
                try:
                    return json.loads(raw.decode("utf-8", "replace"))
                except json.JSONDecodeError:
                    return None
    return None


def raw_record(r: dict, computer_name, path: str) -> dict:
    """Any other general.json type (--types): its fields as MemProcFS wrote them."""
    data = {k: v for k, v in r.items() if k not in ("class", "ver", "sys", "type")}
    data["process"] = data.pop("proc", None)
    return _rec(f"memory_{r.get('type', 'unknown').replace('-', '_')}", data, computer_name, source_path=path)


def timeline_record(r: dict, computer_name, path: str) -> Optional[dict]:
    """One timeline.json line; None when its type, action or date isn't one MemProcFS writes (a damaged line)."""
    t, action, date = (r.get("type") or "").strip(), (r.get("action") or "").strip(), (r.get("date") or "").strip()
    if t not in TIMELINE_DESC or action not in TIMELINE_ACTIONS or not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", date):
        return None
    ts = _json_time(date)
    data = {"type": t, "action": action, "pid": r.get("pid") or None, "text": r.get("desc")}
    num_name, hex_name = TIMELINE_FIELDS.get(t, ("num", "hex"))
    if num_name:
        data[num_name] = r.get("num")
    if hex_name:
        data[hex_name] = r.get("hex")
    return _rec("memory_timeline", data, computer_name, ts, TIMELINE_DESC[t].get(action, "Unknown Time"), "event", path)


def registry_record(r: dict, computer_name, path: str) -> Optional[dict]:
    key = r.get("key")
    if r.get("type") == "key":
        ts = _json_time(r.get("lastwrite"))
        return _rec("memory_registry_key", {"key_path": key, "key_last_write_time": ts}, computer_name, ts,
                    "Key Last Written", "config", path)
    if r.get("type") == "value" and isinstance(r.get("value"), dict):
        v = r["value"]
        # REG_DWORD/QWORD as hex digits, binary types as a hex+ASCII dump of the first 256 bytes (m_fc_registry.c).
        return _rec("memory_registry_value", {"key_path": key, "name": v.get("name"), "type": v.get("type"),
                                              "size": v.get("size"), "data": v.get("data")}, computer_name,
                    source_path=path)
    return None


class _Progress:
    """--progress: one stderr line rewritten in place, by bytes read of each file."""

    def __init__(self, on: bool):
        self.on, self.last, self.shown = on, 0.0, False

    def show(self, name: str, done: int, total: int, records: int, force: bool = False) -> None:
        now = time.monotonic()
        if self.on and (force or now - self.last >= 0.2):
            self.last, self.shown = now, True
            frac = min(done / total, 1.0) if total else 1.0
            line = f"{name} [{'#' * int(frac * 25):<25}] {frac:4.0%} {done / 1e6:,.0f}/{total / 1e6:,.0f} MB {records:,} records"
            sys.stderr.write("\r" + line[:79].ljust(79))
            sys.stderr.flush()

    def end(self) -> None:
        if self.shown:
            sys.stderr.write("\n")
            sys.stderr.flush()
            self.shown = False


class _Duplicate(ValueError):
    pass


def _no_duplicates(pairs: list) -> dict:
    """json object_pairs_hook: two lines spliced into one still parse, with the second's keys repeated."""
    out = dict(pairs)
    if len(out) != len(pairs):
        raise _Duplicate("repeated key")
    return out


def _lines(path: Path, stats: dict, key: str, prog: _Progress, strict: bool = False) -> Iterable[dict]:
    """A JSON-lines file's objects; lines that don't parse (with strict, also a line with a repeated key) are counted
    in stats["broken_lines"][key]."""
    hook = _no_duplicates if strict else None
    total = path.stat().st_size
    done = 0
    with path.open("rb") as fh:
        for n, raw in enumerate(fh, 1):
            done += len(raw)
            if n % 20000 == 0:
                prog.show(path.name, done, total, stats["records"])
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line.decode("utf-8", "replace"), object_pairs_hook=hook)
            except (json.JSONDecodeError, _Duplicate):
                stats["broken_lines"][key] = stats["broken_lines"].get(key, 0) + 1
                continue
            if isinstance(obj, dict):
                yield obj
            else:
                stats["broken_lines"][key] = stats["broken_lines"].get(key, 0) + 1
    prog.show(path.name, total, total, stats["records"], force=True)
    prog.end()


def run(json_dir: Path, computer_name: Optional[str] = None, timeline: bool = True, registry: bool = False,
        types: Optional[set] = None, progress: bool = False) -> Iterable[dict]:
    """Records, streamed; the stats dict comes last as a memory_parse_run record."""
    types = set(types or ())
    stats: dict = {"records": 0, "types": {}, "skipped_types": {}, "broken_lines": {}, "unknown_timeline_lines": 0,
                   "files": {}, "problems": []}
    prog = _Progress(progress)
    general = json_dir / "general.json"
    files = {"general.json": general, "timeline.json": json_dir / "timeline.json", "registry.json": json_dir / "registry.json"}
    for name, p in files.items():
        stats["files"][name] = p.stat().st_size if p.is_file() else None
    if not general.is_file():
        stats["problems"].append(f"{general} not found: no processes, findings or network records")

    def emit(rec: dict) -> dict:
        stats["records"] += 1
        stats["types"][rec["artifact_type"]] = stats["types"].get(rec["artifact_type"], 0) + 1
        return rec

    system = None
    modules: dict = {}
    if general.is_file() and not computer_name:
        found = find_system(general)
        computer_name = _none((found or {}).get("desc"))
    if general.is_file():
        for r in _lines(general, stats, "general.json", prog):
            t = r.get("type")
            if t == "systeminformation":
                system = system_record(r, computer_name, "general.json")
                yield emit(system)
                continue
            if t in ("module", "module-codeview", "module-versioninfo"):
                # Three lines per module, joined on process and base address.
                m = modules.setdefault((r.get("pid"), r.get("addr")), {"name": r.get("desc"), **_proc(r), "base": r.get("addr")})
                if t == "module":
                    m.update(end=r.get("addr2"), size=r.get("size"), wow64=r.get("num") == 32)
                elif t == "module-codeview":
                    f, _cut = fields(r.get("desc2"), CODEVIEW_KEYS, "=")
                    m.update(pdb=_none(f.get("PDB")), pdb_guid=_none(f.get("GUID")), pdb_age=_int(f.get("AGE")))
                else:
                    f, _cut = fields(r.get("desc2"), VERSION_KEYS, "=")
                    m.update({re.sub(r"(?<!^)([A-Z])", r"_\1", k).lower(): _none(f.get(k)) for k in VERSION_KEYS})
                continue
            if t == "handle" and not (t in types or "all" in types):
                rec = handle_record(r, computer_name, "general.json")
                if rec:
                    yield emit(rec)
                else:
                    stats["skipped_types"]["handle"] = stats["skipped_types"].get("handle", 0) + 1
                continue
            if t in CORE_TYPES:
                rec = general_record(r, computer_name, "general.json")
                if rec:
                    yield emit(rec)
            elif t in types or "all" in types:
                yield emit(raw_record(r, computer_name, "general.json"))
            else:
                stats["skipped_types"][t] = stats["skipped_types"].get(t, 0) + 1
        for m in modules.values():
            yield emit(_rec("memory_module", m, computer_name, source_path="general.json"))
    if timeline and files["timeline.json"].is_file():
        for r in _lines(files["timeline.json"], stats, "timeline.json", prog, strict=True):
            rec = timeline_record(r, computer_name, "timeline.json")
            if rec:
                yield emit(rec)
            else:
                stats["unknown_timeline_lines"] += 1
    if registry and files["registry.json"].is_file():
        for r in _lines(files["registry.json"], stats, "registry.json", prog):
            rec = registry_record(r, computer_name, "registry.json")
            if rec:
                yield emit(rec)
    damaged = stats["broken_lines"].get("timeline.json", 0) + stats["unknown_timeline_lines"]
    if damaged:
        stats["problems"].append(f"timeline.json: {damaged:,} damaged lines skipped (MemProcFS builds the file on the "
                                 "fly and it was read in pieces; those entries are lost)")
    for name in ("general.json", "registry.json"):
        if stats["broken_lines"].get(name):
            stats["problems"].append(f"{name}: {stats['broken_lines'][name]:,} lines that aren't JSON skipped")
    sysdata = system["data"] if system else {}
    stats.update(computer_name=computer_name, capture_time=sysdata.get("capture_time"), boot_time=sysdata.get("boot_time"),
                 time_zone=sysdata.get("time_zone"), memprocfs_version=sysdata.get("memprocfs_version"),
                 timeline_read=timeline, registry_read=registry, ok=general.is_file())
    run_rec = _rec("memory_parse_run", dict(stats), computer_name, source_path=str(json_dir))
    yield run_rec


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="MemProcFS forensic JSON (general.json, timeline.json, registry.json) as records.")
    parser.add_argument("json_dir", type=Path, help="the folder holding MemProcFS's forensic/json files")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None, help="default: the computer name MemProcFS read from memory")
    parser.add_argument("--no-timeline", action="store_true", help="leave timeline.json out")
    parser.add_argument("--registry", action="store_true", help="also read registry.json (keys and values in memory)")
    parser.add_argument("--types", default="", help="comma-separated bulk general.json types to keep as written "
                                                    "(handle, thread, vad, pte, heap, kobj, device, amcache-file, ..., or all)")
    parser.add_argument("--progress", action="store_true", help="show a bar per file while reading (stderr)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    if not args.json_dir.is_dir():
        parser.error(f"{args.json_dir} is not a folder")
    types = {t.strip() for t in args.types.split(",") if t.strip()}
    out = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    count, stats = 0, {}
    try:
        for rec in run(args.json_dir, args.comp_name, not args.no_timeline, args.registry, types, args.progress):
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            count += 1
            if rec["artifact_type"] == "memory_parse_run":
                stats = rec["data"]
    finally:
        if args.output:
            out.close()
    kinds = ", ".join(f"{v:,} {k[7:]}" for k, v in sorted(stats.get("types", {}).items()))
    print(f"{Path(sys.argv[0]).name}: {stats.get('computer_name')}, captured {stats.get('capture_time')}: {kinds}", file=sys.stderr)
    _summarize(count, stats.get("problems", []), args.output or "stdout")


if __name__ == "__main__":
    main()
