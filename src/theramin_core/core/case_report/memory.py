"""The memory pages (MemProcFS and Volatility output)."""
from __future__ import annotations

import re
from collections import Counter, defaultdict

from ._common import rec, _evil_type, _first, _memory_processes


# FindEvil types whose description names something (a rule, driver, module, thread issue); the others describe a page.
_EVIL_NAMED = ("DRIVER_PATH", "PE_NOLINK", "THREAD", "AV_DETECT", "PE_INJECT")
MEMORY_EVIL_SAMPLES = 5
# winnt.h (mingw-w64): PROCESS_CREATE_THREAD 0x2, PROCESS_VM_OPERATION 0x8, PROCESS_VM_WRITE 0x20.
PROCESS_INJECT_RIGHTS = 0x2 | 0x8 | 0x20
PROCESS_WRITE_RIGHTS = 0x8 | 0x20


def memory_section(recs: dict) -> dict:
    """MemProcFS's view of a memory image (memprocfs_parser.py): the process tree with what stands out per process,
    FindEvil grouped by finding, rule and process, connections and the DNS cache, services, drivers and tasks,
    modules, unloaded modules, prefetch and Amcache as memory held them, handles, and the timeline around the incident."""
    system = _first(recs, "memory_system")
    run = _first(recs, "memory_parse_run")
    evil = [r["data"] for r in recs.get("memory_findevil", [])]
    procs = _memory_processes(recs)
    # Tree order: children under their parent, by start time; a process whose parent isn't in memory is a root.
    children: dict = defaultdict(list)
    for p in procs.values():
        parent = p["ppid"] if p["ppid"] in procs and p["ppid"] != p["pid"] else None
        children[parent].append(p)
    order, seen = [], set()

    def walk(pid, depth):
        for c in sorted(children.get(pid, []), key=lambda x: (x["created"] or "", x["pid"] or 0)):
            if c["pid"] in seen:
                continue
            seen.add(c["pid"])
            c["depth"], c["order"] = depth, len(order)
            order.append(c)
            walk(c["pid"], depth + 1)
    walk(None, 0)
    for p in procs.values():  # a parent loop leaves processes unreached
        if p["pid"] not in seen:
            p["depth"], p["order"] = 0, len(order)
            order.append(p)
    flagged_tree = set()
    for p in order:
        if p["notes"]:
            cur = p
            while cur and cur["pid"] not in flagged_tree:
                flagged_tree.add(cur["pid"])
                cur = procs.get(cur["ppid"]) if cur["ppid"] != cur["pid"] else None
    for p in order:
        p["in_flagged_branch"] = p["pid"] in flagged_tree
    flagged = {p["pid"] for p in order if p["notes"]}
    pname = lambda pid: procs[pid]["name"] if pid in procs else None  # noqa: E731

    groups: dict = {}
    for e in evil:
        finding = e.get("finding") or ""
        desc = e.get("description") or ""
        rule = re.sub(r"\s*\[\d+\]$", "", desc) if finding.startswith("YR_") else (desc if finding in _EVIL_NAMED else None)
        key = (finding, rule, e.get("pid"))
        g = groups.get(key)
        if g is None:
            meaning, fp = _evil_type(finding)
            g = groups[key] = {"finding": finding, "rule": rule, "pid": e.get("pid"), "process": e.get("process"),
                               "count": 0, "rank": e.get("index"), "addresses": [], "samples": [],
                               "meaning": meaning, "false_positives": fp}
        g["count"] += 1
        g["rank"] = min(g["rank"], e.get("index")) if g["rank"] is not None and e.get("index") is not None else g["rank"]
        if len(g["addresses"]) < MEMORY_EVIL_SAMPLES and e.get("address"):
            g["addresses"].append(e["address"])
        if rule is None and desc and len(g["samples"]) < 3:
            g["samples"].append(desc)
    for g in groups.values():
        p = procs.get(g["pid"])
        g["process_path"] = (p["image_path"] or p["kernel_path"]) if p else None
    evil_groups = sorted(groups.values(), key=lambda g: (g["rank"] if g["rank"] is not None else 1 << 30))

    connections = []
    for r in recs.get("memory_network", []):
        d = r["data"]
        connections.append({k: d.get(k) for k in ("protocol", "ip_version", "state", "src_ip", "src_port", "dst_ip", "dst_port",
                                                   "pid", "process", "process_path")} | {"created": r["timestamp"]} | rec(r))
    for c in connections:
        c["remote"] = bool(c["dst_ip"]) and not re.match(r"^(127\.|::1$|0\.0\.0\.0$|::$)", c["dst_ip"] or "")
    dns = [{k: r["data"].get(k) for k in ("name", "type", "ttl", "data")} for r in recs.get("memory_dns_cache", [])]
    services = [{k: r["data"].get(k) for k in ("name", "display_name", "state", "start", "type", "user", "image_path", "path",
                                               "pid", "process", "truncated")} for r in recs.get("memory_service", [])]
    drivers = [{k: r["data"].get(k) for k in ("name", "service", "path", "size")} for r in recs.get("memory_driver", [])]
    driver_flags = {re.search(r"Driver:\[(.*?)\]", e.get("description") or "").group(1)
                    for e in evil if e.get("finding") == "DRIVER_PATH" and re.search(r"Driver:\[(.*?)\]", e.get("description") or "")}
    for d in drivers:
        d["findevil"] = d["name"] in driver_flags
    for s in services:
        s["windows"] = bool(re.search(r"\\windows\\|^\\?systemroot\\|^system32\\", (s["image_path"] or s["path"] or "").lower().lstrip('"')))
    tasks = [{k: r["data"].get(k) for k in ("path", "user", "command", "arguments", "truncated")}
             for r in recs.get("memory_scheduled_task", [])]

    # Modules: one row per name (MemProcFS's JSON has no module paths), the processes that loaded it.
    mods: dict = {}
    for r in recs.get("memory_module", []):
        d = r["data"]
        m = mods.setdefault((d.get("name") or "").lower(), {"name": d.get("name"), "pids": set(), "company": None, "description": None,
                                                            "version": None, "pdb": None, "wow64": False})
        m["pids"].add(d.get("pid"))
        for k, src in (("company", "company_name"), ("description", "file_description"), ("version", "file_version"), ("pdb", "pdb")):
            m[k] = m[k] or d.get(src)
        m["wow64"] = m["wow64"] or bool(d.get("wow64"))
    modules = []
    for m in mods.values():
        pids = sorted(p for p in m.pop("pids") if p is not None)
        notes = []
        if len(pids) == 1:
            notes.append("in one process only")
        if not m["company"] and not m["pdb"]:
            notes.append("no version or PDB info")
        if any(p in flagged for p in pids):
            notes.append("in a process that stands out")
        modules.append({**m, "process_count": len(pids), "processes": [f"{pname(p) or '?'} ({p})" for p in pids[:12]],
                        "more_processes": max(0, len(pids) - 12), "flagged_pids": [p for p in pids if p in flagged], "notes": notes})
    unloaded: dict = {}
    for r in recs.get("memory_unloaded_module", []):
        d = r["data"]
        u = unloaded.setdefault(((d.get("name") or "").lower(), d.get("pid")), {"name": d.get("name"), "pid": d.get("pid"),
                                                                                "process": d.get("process"), "count": 0, "size": d.get("size")})
        u["count"] += 1
    for u in unloaded.values():
        u["flagged"] = u["pid"] in flagged
    prefetch = [{"executable": r["data"].get("executable"), "file": r["data"].get("prefetch_file"), "run_count": r["data"].get("run_count"),
                 "last_run": r["timestamp"], "run_times": r["data"].get("run_times") or []} for r in recs.get("memory_prefetch", [])]
    amcache = []
    for a in recs.get("_memory_amcache", []):
        kind, _, what = (a["text"] or "").partition(" record updated: ")
        amcache.append({**rec(a), "time": a["time"], "inventory": kind.replace("AmCache ", "").replace(" inventory", ""), "entry": what or None})

    handles = []
    for r in recs.get("memory_handle", []):
        d = r["data"]
        try:
            access = int(d.get("access") or "0", 16)
        except ValueError:
            access = 0
        h = {"pid": d.get("pid"), "process": d.get("process"), "type": d.get("object_type"), "name": d.get("name"),
             "access": d.get("access"), "target_pid": d.get("target_pid"), "flagged": d.get("pid") in flagged, "notes": []}
        if h["type"] == "Process" and h["target_pid"] is not None and h["target_pid"] != h["pid"]:
            h["notes"].append("another process")
            if access & PROCESS_INJECT_RIGHTS == PROCESS_INJECT_RIGHTS:
                h["notes"].append("can write its memory and start threads")
            elif access & PROCESS_WRITE_RIGHTS == PROCESS_WRITE_RIGHTS:
                h["notes"].append("can write its memory")
            h["target_flagged"] = h["target_pid"] in flagged
        handles.append(h)

    tl = recs.get("_memory_timeline")
    if tl:
        for t_ in tl["threads"]:
            t_["process"] = pname(t_["pid"])
            t_["flagged"] = t_["pid"] in flagged
        for row in tl["rows"]:
            row["process"] = pname(row["pid"])
            row["flagged"] = row["pid"] in flagged
    return {"present": bool(procs or evil or system), "system": system,
            "run": {k: run.get(k) for k in ("records", "types", "skipped_types", "problems", "timeline_read", "registry_read",
                                            "memprocfs_version")} if run else {},
            "processes": order, "findevil": evil_groups, "findevil_total": len(evil),
            "findevil_by_type": dict(sorted(Counter(e.get("finding") for e in evil).items(), key=lambda x: -x[1])),
            "connections": connections, "dns": dns, "services": services, "drivers": drivers, "tasks": tasks,
            "modules": modules, "unloaded": sorted(unloaded.values(), key=lambda u: (u["name"] or "").lower()),
            "prefetch": prefetch, "amcache": amcache, "handles": handles, "handles_read": "memory_handle" in recs or
            bool((run.get("types") or {}).get("memory_handle")), "timeline": tl}


__all__ = [
    'MEMORY_EVIL_SAMPLES',
    'PROCESS_INJECT_RIGHTS',
    'PROCESS_WRITE_RIGHTS',
    '_EVIL_NAMED',
    'memory_section',
]
