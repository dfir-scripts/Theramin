"""What ran: Prefetch, Amcache, BAM/DAM, Shimcache, PCA, PowerShell history, other execution evidence."""
from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from typing import Any, Optional
from ._common import rec


def amcache_extra_section(recs: dict) -> dict:
    """Old-layout Root\\Orphan entries resolved against the $MFT, and Root\\Generic file IDs (SHA1s) noting
    which Amcache has no other entry for."""
    orphans = []
    for o in recs.get("_amcache_orphans", []):
        if o["mft_now_sequence"] is None:
            state = "no such $MFT entry" if recs.get("_mft_entries") else "no $MFT in the case"
        elif o["mft_now_sequence"] == o["mft_sequence"]:
            state = "deleted file" if o["mft_deleted"] else "same file"
        else:
            state = f"entry reused (sequence now {o['mft_now_sequence']})"
        orphans.append({**rec(o), **o, "state": state,
                        "path": o["mft_path"] if o["mft_now_sequence"] == o["mft_sequence"] else None})
    file_sha1 = {(r["data"].get("sha1") or "").lower() for r in recs.get("amcache:file", [])}
    generic = [{"id": r["data"].get("entry_key"), "sha1": r["data"].get("sha1"), "values": r["data"].get("values") or {},
                "key_time": r["data"].get("key_last_write_time"), "only_here": bool(r["data"].get("sha1")) and r["data"]["sha1"] not in file_sha1}
               for r in recs.get("amcache:generic", [])]
    return {"orphans": orphans, "generic": generic}


_VOLUME_PREFIX = re.compile(r"^\\VOLUME\{[^}]*\}", re.I)
_WINDOWS_DIR = re.compile(r"^(?:[a-z]:|sysvol|\\device\\harddiskvolume\d+|%systemroot%|%windir%)?\\windows\\", re.I)


def _iso_utc(v: Any) -> Optional[str]:
    """`2023-02-21 18:48:42.626` (PCA, UTC with no zone) -> 2023-02-21T18:48:42Z; ISO passes through."""
    if not isinstance(v, str) or not v:
        return None
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})", v)
    return f"{m.group(1)}T{m.group(2)}Z" if m else v


def prefetch_section(recs: dict) -> list[dict]:
    """One row per .pf file. The executable's path is the loaded-file entry
    named like it (the name in the header is cut at 29 characters), with the
    \\VOLUME{...} prefix dropped, as PECmd reports it. Run times are the
    file's up-to-8 recorded runs, newest first."""
    runs: dict[str, list[str]] = defaultdict(list)
    for r in recs.get("prefetch_run_event", []):
        d = r["data"]
        if d.get("run_timestamp"):
            runs[(d.get("prefetch_filename") or "").lower()].append(d["run_timestamp"])
    rows = []
    for r in recs.get("prefetch_metadata", []):
        d = r["data"]
        name = d.get("executable_name") or ""
        path = None
        files = []
        for f in d.get("loaded_files") or []:
            fn = (f.get("filename") or "") if isinstance(f, dict) else str(f)
            if not fn:
                continue
            files.append(_VOLUME_PREFIX.sub("", fn))
            base = re.split(r"[\\/]", fn)[-1]
            if path is None and name and base.upper().startswith(name.upper()):
                path = files[-1]
        times = sorted(set(runs.get((d.get("prefetch_filename") or "").lower(), [])), reverse=True)
        macb = d.get("source_macb") if isinstance(d.get("source_macb"), dict) else {}
        rows.append({**rec(r), 
            "name": name, "path": path, "run_count": d.get("run_count"), "last_run": times[0] if times else None,
            "previous_runs": times[1:], "prefetch_file": d.get("prefetch_filename"),
            "volumes": [v.get("serial_number") for v in d.get("volumes") or [] if isinstance(v, dict) and v.get("serial_number")],
            "pf_created": macb.get("created"), "pf_modified": macb.get("modified"),
            "windows": bool(path and _WINDOWS_DIR.match(path)),
            "files": files,
        })
    rows.sort(key=lambda x: x["last_run"] or "", reverse=True)
    return rows


def prefetch_file_table(rows: list[dict]) -> list[str]:
    """Each row's "files" (the .pf file's loaded files, in its order) becomes
    indexes into one list of the host's distinct paths, returned: the same
    DLLs appear in most .pf files (testpc01: 28,144 entries, 8,276 paths)."""
    table: list[str] = []
    index: dict[str, int] = {}
    for r in rows:
        ids = []
        for f in r.get("files") or []:
            if f not in index:
                index[f] = len(table)
                table.append(f)
            ids.append(index[f])
        r["files"] = ids
    return table


def amcache_files_section(recs: dict) -> list[dict]:
    """InventoryApplicationFile (and older File) entries. Key last written is
    when Windows (re)wrote the entry; the link date is the PE header's build
    time, not anything that happened on this machine."""
    rows = []
    for r in recs.get("amcache:file", []):
        d = r["data"]
        other = d.get("other_values") if isinstance(d.get("other_values"), dict) else {}
        path = d.get("full_path") or d.get("name")
        rows.append({**rec(r), 
            "path": path, "sha1": d.get("sha1"), "publisher": d.get("publisher"), "version": d.get("version"),
            "product": other.get("ProductName") or d.get("product_name"), "original_name": other.get("OriginalFileName"),
            "binary_type": d.get("binary_type"), "size": d.get("size"),
            "key_time": d.get("key_last_write_time"), "link_time": d.get("link_time") or d.get("link_date"),
            "windows": bool(path and _WINDOWS_DIR.match(path)), "hash_only": bool(d.get("hash_only")),
        })
    rows.sort(key=lambda x: x["key_time"] or "", reverse=True)
    return rows


def bam_section(recs: dict, resolve) -> list[dict]:
    rows = []
    for at in ("bam", "dam"):
        for r in recs.get(at, []):
            d = r["data"]
            sid = d.get("user_sid") or r.get("user")
            path = d.get("executable_path") or ""
            rows.append({**rec(r), "source": at.upper(), "user": (resolve(sid)["name"] or sid) if sid else None, "sid": sid,
                         "path": path, "last_run": d.get("run_timestamp"), "key_time": d.get("key_last_write_time"),
                         "packaged": "\\" not in path, "windows": bool(_WINDOWS_DIR.match(path))})
    rows.sort(key=lambda x: x["last_run"] or "", reverse=True)
    return rows


def pca_section(recs: dict) -> list[dict]:
    """PcaAppLaunchDic.txt (last launch per program) and PcaGeneralDb0/1.txt
    (entries with a message, e.g. an abnormal exit). Times are UTC."""
    rows = []
    for r in recs.get("pca:app_launch", []):
        d = r["data"]
        rows.append({**rec(r), "source": "AppLaunchDic", "path": d.get("full_path"), "time": _iso_utc(d.get("last_execution_time")),
                     "description": None, "vendor": None, "version": None, "message": None})
    for r in recs.get("pca:general_db_entry", []):
        d = r["data"]
        rows.append({**rec(r), "source": "GeneralDb", "path": d.get("full_path"), "time": _iso_utc(d.get("execution_timestamp")),
                     "description": d.get("description"), "vendor": d.get("vendor"), "version": d.get("file_version"),
                     "message": d.get("message")})
    rows.sort(key=lambda x: x["time"] or "", reverse=True)
    return rows


def other_execution_section(recs: dict) -> dict:
    """Execution evidence beyond the main sources. Each is timed by its key's
    last write unless the artifact records its own time (RADAR's detection)."""
    rows = []

    def add(source, r, program, detail=None, time=None, desc=None):
        rows.append({**rec(r), "source": source, "user": r.get("user"), "program": program, "detail": detail,
                     "time": time if time is not None else r.get("timestamp"),
                     "time_desc": desc if time is not None else r.get("timestamp_desc")})
    for r in recs.get("usrclass:muicache", []):
        d = r["data"]
        add("MUICache", r, d.get("program"), " \u00b7 ".join(x for x in (d.get("friendly_app_name"), d.get("application_company")) if x) or d.get("description"))
    for r in recs.get("user_activity:audio_policy_app", []):
        add("Audio mixer (app played sound)", r, r["data"].get("application"))
    detected = {(r["data"].get("application_name") or "").lower() for r in recs.get("execution:heap_leak_detection", [])}
    for r in recs.get("execution:heap_leak_detection", []):
        add("RADAR heap-leak detection", r, r["data"].get("application_name"))
    for r in recs.get("execution:heap_leak_diagnosed_app", []):
        if (r["data"].get("application_name") or "").lower() not in detected:
            add("RADAR heap-leak detection", r, r["data"].get("application_name"))
    for r in recs.get("thirdparty:sysinternals_tool_usage", []):
        d = r["data"]
        add("Sysinternals EULA accepted", r, d.get("tool_name"), None if d.get("eula_accepted") else "EULA key present, not accepted")
    for r in recs.get("execution:ras_tracing", []):
        d = r["data"]
        add("RAS tracing key", r, d.get("program") or d.get("subkey"), " \u00b7 ".join(x for x in (d.get("component"), "WOW6432Node" if d.get("wow6432node") else None) if x))
    rows.sort(key=lambda x: x["time"] or "", reverse=True)
    drivers = []
    for r in recs.get("amcache:driver_binary", []):
        d = r["data"]
        drivers.append({**rec(r), "name": d.get("driver_name"), "path": d.get("entry_key"), "company": d.get("driver_company"),
                        "product": d.get("product"), "version": d.get("driver_version"), "service": d.get("service"),
                        "signed": d.get("driver_signed"), "in_box": d.get("driver_in_box"), "kernel": d.get("driver_is_kernel_mode"),
                        "file_modified": d.get("driver_last_write_time") or d.get("driver_last_write_date"),
                        "key_time": d.get("key_last_write_time")})
    drivers.sort(key=lambda x: x["key_time"] or "", reverse=True)
    return {"rows": rows, "drivers": drivers}


# Shapes worth a second look in a PowerShell history line (facts about the command).
_PS_MARKERS = (
    (re.compile(r"(?i)historysavestyle\s+savenothing|clear-history|consolehost_history"), "history tampering"),
    (re.compile(r"(?i)\s-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{20,}"), "encoded command"),
    (re.compile(r"(?i)downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient|curl\s|wget\s"), "download"),
    (re.compile(r"(?i)\biex\b|invoke-expression"), "Invoke-Expression"),
    (re.compile(r"(?i)-ex(ecutionpolicy)?\s+bypass|set-executionpolicy"), "execution policy"),
    (re.compile(r"(?i)wevtutil\s+cl|clear-eventlog|remove-eventlog"), "clears event logs"),
    (re.compile(r"(?i)set-mppreference|add-mppreference|disablerealtimemonitoring"), "Defender settings"),
    (re.compile(r"(?i)invoke-command|enter-pssession|new-pssession|-computername"), "remoting"),
)


def powershell_history_section(recs: dict) -> list[dict]:
    rows = []
    position: dict[tuple, int] = defaultdict(int)
    for r in recs.get("powershell:history_command", []):
        d = r["data"]
        key = (r.get("user"), r.get("source_path"))
        position[key] += 1
        command = d.get("command") or ""
        rows.append({**rec(r), "user": r.get("user"), "host": d.get("host_name"), "line": position[key], "command": command,
                     "notes": [label for rx, label in _PS_MARKERS if rx.search(command)]})
    return rows


def shimcache_section(recs: dict) -> dict:
    """In AppCompatCache order (position 0 = most recent insert). `executed`
    is shimcache_parser.py's tag 0x100 test when the record has `data_tags`
    (Windows 10/11) and its insertion flag 0x2 test when it has
    `insertion_flags` (Windows 8.1); older output only has `execution_flag`
    (the last 4 bytes of Data), read here as executed only when it is 0 or 1
    -- it also holds machine types. Packaged-app entries have a tab-separated
    path whose fifth field is the package (Windows 10/11) or a `package`
    field (Windows 8.1)."""
    rows, key_time = [], None
    for r in recs.get("shimcache", []):
        d = r["data"]
        path = d.get("path") or ""
        fields = path.split("\t")
        packaged = len(fields) >= 6
        flag = d.get("execution_flag")
        if "data_tags" in d or "insertion_flags" in d:
            executed = d.get("executed")
        else:
            executed = {0: False, 1: True}.get(flag) if isinstance(flag, int) else None
        rows.append({**rec(r), 
            "position": d.get("position"), "path": fields[4] if packaged else path,
            "package": "\t".join(fields) if packaged else d.get("package"), "packaged": packaged or bool(d.get("package")),
            "arch": fields[3] if packaged else None, "last_modified": d.get("last_modified"),
            "executed": executed, "flag": flag, "machine_type": d.get("machine_type"),
            "windows": bool(re.match(r"^(?:[a-z]:|sysvol)?\\windows\\", path, re.I)),
        })
        key_time = key_time or d.get("key_last_write_time")
    rows.sort(key=lambda x: x["position"] if isinstance(x["position"], int) else 1 << 30)
    return {"entries": rows, "key_time": key_time}


__all__ = [
    '_PS_MARKERS',
    '_VOLUME_PREFIX',
    '_WINDOWS_DIR',
    '_iso_utc',
    'amcache_extra_section',
    'amcache_files_section',
    'bam_section',
    'other_execution_section',
    'pca_section',
    'powershell_history_section',
    'prefetch_section',
    'prefetch_file_table',
    'shimcache_section',
]
