"""Files & user activity: recent files, LNK, jump lists, ShellBags, Recycle Bin, browsers, Windows Timeline, UserAssist, SRUM, writable folders, file history."""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional
try:
    import duckdb
except ImportError:  # reported by main()
    duckdb = None

from theramin_core.core.resources import limit_duckdb
from theramin_core.core.parsers.shellbags.shellbags_parser import THIS_PC_FOLDERS

from ._common import REC_LIMIT, rec, STORE_NAME, _json, _tie
from .read import _read_file_history


# Browser visits listed one by one, newest first, per host (domains count them all).
VISIT_LIMIT = 2000
# Programs, scripts, archives, shortcuts and disk images: the file list; every file is counted per folder.
WRITABLE_EXTENSIONS = {"exe", "dll", "sys", "scr", "com", "cpl", "ocx", "msi", "msp", "ps1", "psm1", "bat", "cmd",
                       "vbs", "vbe", "js", "jse", "wsf", "hta", "jar", "py", "lnk", "url", "zip", "7z", "rar", "cab",
                       "iso", "img", "vhd", "vhdx"}


COMPONENT_FOLDER = re.compile(r"^(amd64|x86|wow64|arm64|msil)_microsoft-windows-.*_31bf3856ad364e35_")


def store_copies_section(recs: dict) -> dict:
    """ntds.dit and SAM/SECURITY/SYSTEM files outside the places Windows keeps them."""
    dsa = None
    for r in recs.get("system_config:ntds_parameters", []):
        dsa = (r["data"].get("DSA Database file") or "").lower().replace("/", "\\") or None
    dsa_drive, dsa_path = (dsa[:2].upper(), dsa[3:]) if dsa and re.match(r"^[a-z]:\\", dsa) else (None, None)
    rows, kept = [], 0
    for e in recs.get("_store_copies", []):
        path = e["full"].replace("/", "\\")
        low = path.lower()
        name = low.rsplit("\\", 1)[-1]
        parts = low.split("\\")
        if not STORE_NAME.search(path):
            continue
        on_other = bool(e["volume"])
        # a Windows component's own copy: a folder named for a component (<arch>_microsoft-windows-..._31bf3856ad364e35_...,
        # Microsoft's public key token), in WinSxS, Windows\servicing\LCU\... or a deleted folder whose parent is unknown --
        # the empty ntds.dit the Directory Services role ships (TESTFS03, TESTDC03; 2026-11-11)
        component = not on_other and any(COMPONENT_FOLDER.match(p) for p in parts[:-1])
        if component:
            kept += 1
            continue
        if name == "ntds.dit":
            usual = (not on_other and (low in ("windows\\ntds\\ntds.dit", "windows\\system32\\ntds.dit") or low.startswith("windows\\winsxs\\")
                                       or re.match(r"^\[unknown\]\\packag~", low)))
            if dsa_path and low == dsa_path and ((e["volume"] or "C:") == dsa_drive):
                usual = True
            kind = "NTDS.dit (AD database)"
        else:
            parent = parts[-2] if len(parts) > 1 else ""
            usual = not on_other and parent in ("config", "regback") and ("system32\\config" in low or low.startswith("[unknown]\\"))
            kind = f"{name.split('.')[0].upper()} hive"
        if usual:
            kept += 1
            continue
        rows.append({**rec(e), "path": (e["volume"] or "C:") + "\\" + path, "kind": kind, "deleted": e["deleted"], "size": e["size"],
                     "note": "parent folder unknown (deleted)" if low.startswith("[unknown]\\") else None,
                     "si_created": e["si_created"], "fn_created": e["fn_created"], "modified": e["modified"],
                     "folder": (e["volume"] or "C:") + "\\" + "\\".join(path.split("\\")[:-1])})
    rows.sort(key=lambda r: r["fn_created"] or r["si_created"] or "", reverse=True)
    return {"copies": rows, "usual": kept, "dsa": dsa}


_PATH_ENV = (("%systemroot%", "\\windows"), ("%windir%", "\\windows"), ("%programdata%", "\\programdata"),
             ("%allusersprofile%", "\\programdata"), ("%public%", "\\users\\public"), ("%systemdrive%", ""))
_PATH_PREFIX = re.compile(r"^(?:\\\\\?\\|\\\?\?\\)?(?:\\device\\harddiskvolume\d+|\\volume\{[^}]*\}|[a-z]:|sysvol(?=\\))?")
_FILE_TOKEN = re.compile(r"[^\\/:*?\"<>|\s,;=']+\.[a-z0-9]{1,5}\b")


def _volume_path(path: Any) -> Optional[str]:
    """A Windows path as the $MFT names it, lowercase, without its volume:
    C:\\Users\\x.exe, \\Device\\HarddiskVolume3\\Users\\x.exe (BAM),
    \\VOLUME{...}\\USERS\\X.EXE (Prefetch), SYSVOL\\Users\\x.exe (Windows 8.1
    Shimcache) and %SystemRoot%\\x.exe all become
    users\\x.exe (the volume itself isn't compared)."""
    if not isinstance(path, str) or not path.strip():
        return None
    p = path.strip().strip('"').replace("/", "\\").lower()
    for var, real in _PATH_ENV:
        if p.startswith(var):
            p = real + p[len(var):]
            break
    return _PATH_PREFIX.sub("", p).lstrip("\\") or None


# Ran: these record a run. Recorded: Amcache and Shimcache also list programs
# that were installed, scanned or only looked at.
RAN_SOURCES = {"Prefetch", "BAM", "DAM", "PCA"}
WRITABLE_PER_FOLDER = 200
WRITABLE_FOLDER_FILES = 500  # each folder's files of every kind, newest first, for its Files count's list


def writable_section(recs: dict, host: dict) -> dict:
    """Files in folders a normal user can write to (WRITABLE_WINDOWS_DIRS
    and the rest above), from the $MFT: every file counted per folder, and
    the programs, scripts, archives and shortcuts listed with the execution
    records naming their path and the persistence entries (autostart,
    services, tasks, WMI, BITS) whose text contains it. Files with neither
    are listed up to WRITABLE_PER_FOLDER per folder, newest first."""
    ran: dict[str, list[dict]] = defaultdict(list)
    for source, rows, when in (("Prefetch", host["prefetch"], "last_run"), ("Amcache", host["amcache_files"], "key_time"),
                               ("PCA", host["pca"], "time"), ("Shimcache", host["shimcache"]["entries"], "last_modified")):
        for r in rows:
            key = _volume_path(r.get("path"))
            if key and not (source == "Shimcache" and r.get("executed") is False):
                ran[key].append({"source": source, "time": r.get(when)})
    for r in host["bam"]:
        key = _volume_path(r.get("path"))
        if key:
            ran[key].append({"source": r["source"], "time": r.get("last_run")})
    persistence: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    for page, rows, label in (("Autostart", host["autostart"], "name"), ("Services", host["services"], "name"),
                              ("Scheduled tasks", host["tasks"]["tasks"], "path"), ("WMI", host["wmi"], "consumer"),
                              ("BITS jobs", host["bits"], "name")):
        for r in rows:
            text = json.dumps(r, default=str).lower().replace("\\\\", "\\")
            for token in set(_FILE_TOKEN.findall(text)):
                persistence[token.rsplit("\\", 1)[-1]].append((page, str(r.get(label) or ""), text))
    folders: dict[tuple, dict] = {}
    candidates: dict[tuple, list] = defaultdict(list)
    every: dict[tuple, list] = defaultdict(list)
    for f in recs.get("_writable", []):
        folder = folders.setdefault((f["kind"], f["folder"]), {
            "kind": f["kind"], "folder": "\\" + f["folder"].lstrip("\\"), "files": 0, "programs": 0, "deleted": 0,
            "ran": 0, "recorded": 0, "persistence": 0, "listed": 0, "newest": None})
        folder["files"] += 1
        every[(f["kind"], f["folder"])].append(f)
        folder["deleted"] += f["deleted"]
        folder["newest"] = max(filter(None, (folder["newest"], f["created"])), default=None)
        name = f["path"].rsplit("/", 1)[-1]
        ext = name.rsplit(".", 1)[1].lower() if "." in name else ""
        if ext not in WRITABLE_EXTENSIONS:
            continue
        folder["programs"] += 1
        key = f["path"].lower().replace("/", "\\")
        runs = sorted(ran.get(key, []), key=lambda x: x["time"] or "", reverse=True)
        variants = [key]
        if f["kind"] == "User Temp":  # users\<name>\appdata\local\temp\<rest>
            rest = key.split("\\", 5)[5]
            variants += [f"%temp%\\{rest}", f"%tmp%\\{rest}"]
        refs = sorted({(page, label) for page, label, text in persistence.get(name.lower(), [])
                       if any(v in text for v in variants)})
        strong = any(r["source"] in RAN_SOURCES for r in runs)
        folder["ran"] += strong
        folder["recorded"] += bool(runs) and not strong
        folder["persistence"] += bool(refs)
        candidates[(f["kind"], f["folder"])].append({**rec(f),
            "kind": f["kind"], "path": "\\" + f["path"].replace("/", "\\"),
            "user": f["path"].split("/")[1] if f["kind"] in ("User Temp", "User Downloads") else None,
            "size": f["size"], "deleted": f["deleted"], "created": f["created"], "modified": f["modified"],
            "fn_created": f["fn_created"], "ran": strong, "runs": runs,
            "persistence": [{"page": p, "entry": e} for p, e in refs]})
    listed = []
    for place, rows in candidates.items():
        rows.sort(key=lambda x: x["created"] or "", reverse=True)
        with_evidence = [r for r in rows if r["runs"] or r["persistence"]]
        rows = with_evidence + [r for r in rows if not (r["runs"] or r["persistence"])][:WRITABLE_PER_FOLDER]
        folders[place]["listed"] = len(rows)
        listed += rows
    listed.sort(key=lambda x: x["created"] or "", reverse=True)
    listed.sort(key=lambda x: (not x["ran"], not x["persistence"], not x["runs"]))
    order = sorted(folders, key=lambda k: (-folders[k]["ran"], -folders[k]["persistence"], -folders[k]["recorded"],
                                           folders[k]["kind"], folders[k]["folder"].lower()))
    # Each folder's files, of every kind (the list above holds programs and the like only): [path, $SI created,
    # $SI modified, size, deleted], newest first. Beside the folder rows, not in them: a row's flag ID is its hash.
    folder_files = []
    for k in order:
        fs = sorted(every[k], key=lambda f: (f["created"] or "", f["path"]), reverse=True)[:WRITABLE_FOLDER_FILES]
        folder_files.append([["\\" + f["path"].replace("/", "\\"), f["created"], f["modified"], f["size"], f["deleted"]]
                             for f in fs])
    return {"files": listed, "folders": [folders[k] for k in order], "folder_files": folder_files,
            "folder_files_limit": WRITABLE_FOLDER_FILES, "mft_entries": recs.get("_mft_entries", 0)}
_FS_COMMAND = re.compile(r"(?i)^(.+?\.(?:exe|dll|sys|com|scr|cpl|ocx|drv|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|msi|jar|py))(?=$|[\s,\"])")
_FS_BAD = re.compile(r"[:*?\"<>|\n]")
_FS_SHORT = re.compile(r"(?:^|\\)[^\\.]{1,6}~\d+(?:\.[^\\.]{0,3})?(?:\\|$)")  # an 8.3 name: the $MFT output has long names only
_FS_SYSVOL = re.compile(r"^windows\\sysvol\\sysvol\\[^\\]+\\")  # a domain controller's junction to SYSVOL\domain
_FS_EXT = re.compile(r"\.[a-z0-9]{1,5}$")


def _fs_key(path: Any, system_drive: str = "c:") -> Optional[str]:
    """The Windows volume's $MFT path (as _volume_path() gives it) of a file path or the program a command line
    starts, or None: no folder, another drive, a share, a per-user variable left unexpanded, an 8.3 short name, not a
    path."""
    if not isinstance(path, str) or not path.strip():
        return None
    s = path.strip()
    if s.startswith('"'):
        s = s[1:].split('"', 1)[0]
    elif m := _FS_COMMAND.match(s):
        s = m.group(1)
    low = s.lower().replace("/", "\\")
    if low.startswith("\\\\") and not low.startswith(("\\\\?\\", "\\\\.\\")):
        return None
    drive = re.match(r"^(?:\\\\[?.]\\|\\\?\?\\)?([a-z]):", low)
    if drive and drive.group(1) + ":" != system_drive.lower():
        return None
    if low.startswith("\\systemroot\\"):
        low = "\\windows" + low[len("\\systemroot"):]
    elif low.startswith(("system32\\", "syswow64\\")):
        low = "windows\\" + low
    key = _volume_path(low)
    if not key or key.startswith("%") or "\\" not in key or _FS_BAD.search(key) or not _FS_EXT.search(key) or _FS_SHORT.search(key):
        return None
    return _FS_SYSVOL.sub(lambda m: "windows\\sysvol\\domain\\", key)


def _fs_paths(host: dict):
    """(row, path) for each row of the pages with an "On disk" column (fsCol() in the page script)."""
    for page in ("prefetch", "amcache_files", "bam", "pca", "lnk", "jumplists", "recyclebin"):
        for r in host[page]:
            yield r, r.get("target") if page == "lnk" else r.get("path")
    for r in host["shimcache"]["entries"]:
        yield r, None if r.get("packaged") else r.get("path")
    for r in host["writable"]["files"]:
        yield r, r.get("path")
    for r in host["services"]:
        yield r, r.get("service_dll") or r.get("image_path")
    for r in host["autostart"]:
        yield r, r.get("value") if isinstance(r.get("value"), str) else None
    for r in host["tasks"]["tasks"]:
        yield r, next((a for a in r["actions"] if _fs_key(a)), None)
    for r in host["bits"]:
        yield r, (r.get("files") or [None])[0]
    for r in host["browser"]["downloads"]:
        yield r, r.get("target")


def file_history_section(name: str, db: Path, recs: dict, host: dict) -> dict:
    """Each file path the execution, persistence and file-access pages show, looked up in the Windows volume's
    $MFT and $UsnJrnl:$J: every row with a path gets its key (`fs`); `files` holds the keys found."""
    system = next((r["data"].get("system_drive") for rs in recs.values() if isinstance(rs, list) for r in rs
                   if isinstance(r, dict) and isinstance(r.get("data"), dict) and r["data"].get("system_drive")), None) or "C:"
    keys = set()
    for row, path in _fs_paths(host):
        key = _fs_key(path, system)
        if key:
            row["fs"] = key
            keys.add(key)
    empty = {"files": {}, "records": {}, "mft": recs.get("_mft_entries", 0), "hard_links": None, "usn": {"count": None, "first": None, "last": None},
             "error": None}
    if not recs.get("_mft_entries"):
        return empty
    if duckdb is None:
        return {**empty, "error": f"duckdb is not installed in {sys.executable}"}
    try:
        con = duckdb.connect(str(db), read_only=True)
        limit_duckdb(con)
    except Exception as exc:  # noqa: BLE001
        print(f"case_report.py: file history not read for {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return {**empty, "error": f"{type(exc).__name__}: {exc}"}
    try:
        return {**_read_file_history(con, name, db.parent.name, keys), "error": None}
    except Exception as exc:  # noqa: BLE001 -- the pages show their rows without it
        print(f"case_report.py: file history not read for {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return {**empty, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        con.close()


_PROFILE_USER = re.compile(r"[\\/]users[\\/]([^\\/]+)[\\/]", re.I)


def _profile_user(user: Optional[str], source_path: Optional[str]) -> Optional[str]:
    if user:
        return user
    m = _PROFILE_USER.search(source_path or "")
    return m.group(1) if m else None


# KNOWNFOLDERID GUIDs that start UserAssist program paths (Microsoft,
# "KNOWNFOLDERID", learn.microsoft.com; the same GUIDs as shellbags_parser.py's table).
_KNOWN_FOLDERS = {
    "1AC14E77-02E7-4E5D-B744-2EB1AE5198B7": "FOLDERID_System", "D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27": "FOLDERID_SystemX86",
    "F38BF404-1D43-42F2-9305-67DE0B28FC23": "FOLDERID_Windows", "905E63B6-C1BF-494E-B29C-65B732D3D21A": "FOLDERID_ProgramFiles",
    "6D809377-6AF0-444B-8957-A3773F02200E": "FOLDERID_ProgramFilesX64", "7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E": "FOLDERID_ProgramFilesX86",
    "A77F5D77-2E2B-44C3-A6A2-ABA601054A51": "FOLDERID_Programs", "0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8": "FOLDERID_CommonPrograms",
    "B4BFCC3A-DB2C-424C-B029-7FE99A87C641": "FOLDERID_Desktop", "374DE290-123F-4565-9164-39C4925E467B": "FOLDERID_Downloads",
    "FDD39AD0-238F-46AF-ADB4-6C85480369C7": "FOLDERID_Documents",
}


def _known_folder(path: str) -> str:
    m = re.match(r"^\{([0-9A-Fa-f-]{36})\}", path)
    name = _KNOWN_FOLDERS.get(m.group(1).upper()) if m else None
    return f"{{{name}}}{path[m.end():]}" if name else path


def userassist_section(recs: dict) -> list[dict]:
    """GUI program launches per user (UserAssist, ROT13-decoded by the parser);
    UEME_CTL* session entries aren't programs and are left out."""
    rows = []
    for r in recs.get("user_activity:userassist", []):
        d = r["data"]
        name = d.get("name") or ""
        if name.startswith("UEME_"):
            continue
        rows.append({**rec(r), "user": r.get("user"), "program": _known_folder(name), "run_count": d.get("run_count"),
                     "focus_count": d.get("focus_count"), "focus_seconds": round(d["focus_time_ms"] / 1000) if isinstance(d.get("focus_time_ms"), int) else None,
                     "last_run": d.get("last_run"), "key_time": d.get("key_last_write_time")})
    rows.sort(key=lambda x: x["last_run"] or "", reverse=True)
    return rows


# FeatureUsage's category subkeys, in the order the page lists them (the user's own actions first). Meanings as
# CrowdStrike's research on the key (2020) describes them; other subkeys are listed after, as they are.
FEATURE_USAGE_CATEGORIES = {
    "AppLaunch": "launched from a pinned taskbar button",
    "AppSwitched": "switched to with its taskbar button",
    "ShowJumpView": "jump list opened (right-click on its taskbar button)",
    "TrayButtonClicked": "taskbar/tray button clicked (Start, Search, Task View, clock, ...)",
    "AppBadgeUpdated": "badge on its taskbar button updated (the app, not the user)",
}


def feature_usage_section(recs: dict) -> dict:
    r"""Taskbar use per user (NTUSER.DAT Explorer\FeatureUsage): {"rows": one per user, category and app, with its
    count and the category key's last write (the only time: the key's newest change, not this app's), "created":
    each user's KeyCreationTime}."""
    order = {c: n for n, c in enumerate(FEATURE_USAGE_CATEGORIES)}
    rows = []
    for r in recs.get("user_activity:feature_usage", []):
        d = r["data"]
        category = d.get("category") or ""
        for name, count in (d.get("counts") or {}).items():
            rows.append({**rec(r), "user": r.get("user"), "category": category,
                         "meaning": FEATURE_USAGE_CATEGORIES.get(category, ""), "app": _known_folder(name or ""),
                         "count": count if isinstance(count, int) else None, "key_time": d.get("key_last_write_time")})
    rows.sort(key=lambda x: (order.get(x["category"], len(order)), x["category"], x["user"] or "",
                             -(x["count"] or 0), x["app"].lower()))
    created = sorted(({"user": r.get("user"), "created": r["data"].get("key_creation_time")}
                      for r in recs.get("user_activity:feature_usage_created", [])), key=lambda x: x["user"] or "")
    return {"rows": rows, "created": created}


# ActivitiesCache.db ActivityType (WxTCmd ActivityEntry.ActivityTypes, Eric Zimmerman, MIT).
_ACTIVITY_TYPES = {2: "Toast notification", 5: "Opened (app, file or page)", 6: "In focus", 10: "Cloud clipboard",
                   16: "Copy/paste"}


def _timeline_app(app_id: Any) -> Optional[str]:
    """WxTCmd's Executable(): the windows_win32 / x_exe_path entry of the AppId
    JSON, else windows_universal, else the first; a known-folder GUID named."""
    apps = _json(app_id)
    if not isinstance(apps, list):
        return app_id if isinstance(app_id, str) else None
    pairs = [((a.get("platform") or "").lower(), a.get("application") or "") for a in apps if isinstance(a, dict)]
    if not pairs:
        return None
    app = next((a for p, a in pairs if p in ("windows_win32", "x_exe_path")), None)
    if app is None:
        app = next((a for p, a in pairs if p == "windows_universal"), None)
    return _known_folder(app if app is not None else pairs[0][1]) or None


def timeline_section(recs: dict) -> list[dict]:
    """Windows Timeline (ActivitiesCache.db) per user. Display text and
    content follow WxTCmd's ReadPayload(); a binary (non-JSON) payload has
    neither. Clipboard text isn't read (activitiescache_parser.py doesn't
    keep ClipboardPayload)."""
    from urllib.parse import unquote
    rows = []
    for r in recs.get("activitiescache:activity", []):
        d = r["data"]
        payload = _json(d.get("payload"))
        payload = payload if isinstance(payload, dict) else {}
        text, content = payload.get("displayText"), None
        if payload.get("contentUri") is not None or payload.get("description") is not None:
            if payload.get("appDisplayName"):
                text = f"{text} ({payload['appDisplayName']})"
            uri = unquote(payload["contentUri"]) if payload.get("contentUri") else None
            content = f"{payload.get('description') or ''} ({uri})".strip() if uri else payload.get("description")
        kind = d.get("activity_type")
        end = d.get("end_time")
        end = None if not end or str(end).startswith("1970-01-01") else end
        rows.append({**rec(r), 
            "user": r.get("user"), "type": _ACTIVITY_TYPES.get(kind, f"type {kind}"), "type_id": kind,
            "app": _timeline_app(d.get("app_id")) or d.get("package_name"), "text": text, "content": content,
            "start": d.get("start_time"), "end": end, "last_modified": d.get("last_modified_time"),
            "active_seconds": payload.get("activeDurationSeconds"), "time_zone": payload.get("userTimezone"),
            "known": kind in _ACTIVITY_TYPES,
        })
    rows.sort(key=lambda x: x["start"] or "", reverse=True)
    return rows


def recent_section(recs: dict) -> list[dict]:
    """Per-user MRU lists. Only the newest entry of an MRU list is dated (by
    its key's last write); the others keep their position."""
    rows = []

    def add(r, kind, value, detail=None, position=None):
        dated = r.get("timestamp") if position in (0, None) else None
        rows.append({**rec(r), "list": kind, "user": r.get("user"), "value": value, "detail": detail, "position": position,
                     "time": dated, "time_desc": r.get("timestamp_desc") if dated else None})

    for r in recs.get("user_activity:recent_doc", []):
        d = r["data"]
        add(r, "RecentDocs" + (f" ({d['subkey']})" if d.get("subkey") else ""), d.get("target_name"), d.get("lnk_name"), d.get("mru_position"))
    for r in recs.get("user_activity:comdlg32", []):
        d = r["data"]
        add(r, f"Open/Save dialog ({d.get('list')})", d.get("path") or d.get("program"),
            d.get("program") if d.get("path") else None, d.get("mru_position"))
    for r in recs.get("user_activity:typed_path", []):
        add(r, "Explorer typed path", r["data"].get("path"))
    for r in recs.get("user_activity:wordwheel_query", []):
        add(r, "Explorer search", r["data"].get("search_term"), None, r["data"].get("mru_position"))
    for r in recs.get("user_activity:ie_typed_url", []):
        add(r, "IE typed URL", r["data"].get("url"))
    for r in recs.get("user_activity:recent_app_item", []):
        d = r["data"]
        add(r, "RecentApps item", d.get("display_name") or d.get("path"), d.get("app_id"))
    for r in recs.get("autostart:runmru", []):
        d = r["data"]
        add(r, "Run dialog (RunMRU)", re.sub(r"\\1$", "", d.get("command") or ""), None, d.get("mru_position"))
    for r in recs.get("applications:office_mru", []):
        d = r["data"]
        rows.append({**rec(r), "list": f"Office {d.get('application') or ''} {d.get('mru_type') or 'MRU'}".strip(), "user": r.get("user"),
                     "value": d.get("path") or d.get("raw_value"), "detail": None if d.get("is_mru_item") else "pinned / place",
                     "position": None, "time": d.get("last_opened"), "time_desc": "Last Opened" if d.get("last_opened") else None})
    for r in recs.get("applications:word_reading_location", []):
        d = r["data"]
        add(r, "Word reading location", d.get("file_path"), f"last position {d.get('datetime_no_zone')} (local)" if d.get("datetime_no_zone") else None)
    for at, label in (("applications:paint_recent_file", "Paint recent files"), ("applications:mmc_recent_console", "MMC recent consoles")):
        for r in recs.get(at, []):
            d = r["data"]
            # MFC "File1..N": File1 is the most recent and the only one the key's time dates.
            position = int(m.group(1)) - 1 if (m := re.match(r"(?i)file(\d+)$", d.get("entry_name") or "")) else None
            add(r, label, d.get("path"), None, position)
    for r in recs.get("applications:regedit_last_key", []):
        add(r, "Regedit last key", r["data"].get("LastKey"))
    for r in recs.get("thirdparty:sevenzip_history", []):
        d = r["data"]
        for i, entry in enumerate(d.get("entries") or []):
            add(r, f"7-Zip {d.get('list') or 'history'}", entry, None, i)
    for r in recs.get("user_activity:mountpoints2", []):
        d = r["data"]
        add(r, "MountPoints2", d.get("remote_path") or d.get("mount_identifier"), " ".join(x for x in (d.get("mount_type"), d.get("label")) if x))
    rows.sort(key=lambda x: x["time"] or "", reverse=True)
    return rows


def lnk_section(recs: dict) -> list[dict]:
    rows = []
    for r in recs.get("_lnk", []):
        src = r.get("source_path") or ""
        rows.append({**rec(r), **r, "user": _profile_user(r.get("user"), src), "lnk": src.replace("\\", "/").rsplit("/", 1)[-1],
                     "lnk_path": src, "recent": bool(re.search(r"[\\/]Recent[\\/]", src, re.I))})
    rows.sort(key=lambda x: x["lnk_modified"] or x["target_accessed"] or "", reverse=True)
    return rows


def jumplist_section(recs: dict) -> list[dict]:
    rows = []
    for r in recs.get("_jumplist", []):
        rows.append({**rec(r), "user": _profile_user(r.get("user"), r.get("source_path")), "app_id": r.get("app_id"),
                     "type": r.get("type"), "path": r.get("path") or r.get("lnk_target"), "args": r.get("lnk_args"),
                     "last_modified": r.get("last_modified"), "pinned": r.get("pinned") == "true",
                     "interactions": r.get("interactions"), "hostname": r.get("hostname"), "mru_position": r.get("mru_position")})
    rows.sort(key=lambda x: x["last_modified"] or "", reverse=True)
    return rows


def recyclebin_section(recs: dict, resolve) -> list[dict]:
    rows = []
    for r in recs.get("recyclebin:deleted_item", []):
        d = r["data"]
        sid = d.get("sid") or r.get("user")
        rows.append({**rec(r), "user": (resolve(sid)["name"] or sid) if sid else None, "path": d.get("original_path"),
                     "size": d.get("original_file_size"), "deleted": d.get("deleted_time"),
                     "present": d.get("content_still_present"), "item": (r.get("source_path") or "").replace("\\", "/").rsplit("/", 1)[-1]})
    rows.sort(key=lambda x: x["deleted"] or "", reverse=True)
    return rows


def file_url_path(url: Optional[str]) -> Optional[str]:
    """A file: URL as the Windows path it names: file:///C:/a%20b -> C:\\a b,
    file://server/share/x -> \\\\server\\share\\x. None for any other URL."""
    from urllib.parse import unquote, urlsplit
    if not url or not url[:5].lower() == "file:":
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    path = unquote(parts.path)
    if parts.netloc and parts.netloc.lower() != "localhost":
        return "\\\\" + parts.netloc + path.replace("/", "\\")
    if re.match(r"^/[A-Za-z]:", path):
        path = path[1:]
    return path.replace("/", "\\") or None


def browser_section(recs: dict) -> dict:
    from urllib.parse import urlsplit
    visits = recs.get("_visits", [])
    domains: dict[str, dict] = {}
    for v in visits:
        # A local or network file opened in the browser is listed by its own path.
        host = file_url_path(v.get("url"))
        if host is None:
            try:
                host = urlsplit(v.get("url") or "").hostname or (v.get("url") or "").split(":", 1)[0]
            except ValueError:
                host = None
        if not host:
            continue
        dm = domains.setdefault(host, {"domain": host, "visits": 0, "first": None, "last": None, "users": set(), "browsers": set()})
        dm["visits"] += int(v["visit_count"]) if str(v.get("visit_count") or "").isdigit() else 1
        t = v.get("time")
        if t:
            dm["first"] = min(dm["first"] or t, t)
            dm["last"] = max(dm["last"] or t, t)
        if v.get("user"):
            dm["users"].add(v["user"])
        if v.get("browser"):
            dm["browsers"].add(v["browser"])
    domain_rows = sorted(({**d, "users": sorted(d["users"]), "browsers": sorted(d["browsers"])} for d in domains.values()),
                         key=lambda d: -d["visits"])
    newest = sorted(visits, key=lambda v: v.get("time") or "", reverse=True)
    downloads = sorted(recs.get("_downloads", []), key=lambda d: d.get("time") or "", reverse=True)
    return {"domains": domain_rows, "visits": newest[:VISIT_LIMIT], "visit_total": len(visits), "visit_limit": VISIT_LIMIT,
            "downloads": downloads, "extensions": recs.get("_extensions", [])}


_OWNPROC = re.compile(r"^svc\.ownproc\.s\d+\.uc[0-9a-f]+\.host[0-9a-f]+_")
_SESSION_SID = re.compile(r"^S-1-5-5-\d+-\d+$")


def _fold_ownproc(rows: list[dict]) -> list[dict]:
    """`svc.ownproc.s0.uc0.host<n>_...` SRUM apps, one per instance and mostly one per logon-session SID
    (S-1-5-5-x-y): 33,228 of TESTPC06's 33,568 rows. Folded into one row per name with the instance
    number replaced, and per account, the logon sessions together; the sums are kept."""
    out, groups = [], {}
    for a in rows:
        if not _OWNPROC.match(a["application"] or ""):
            out.append(a)
            continue
        session = bool(_SESSION_SID.match(str(a["user"] or "")))
        name = _OWNPROC.sub("svc.ownproc.s*.uc*.host*_", a["application"])
        g = groups.get((name, None if session else a["user"]))
        if g is None:
            g = groups[(name, None if session else a["user"])] = {**a, "application": name, "instances": 0, "sessions": 0}
            out.append(g)
        else:
            for k, v in a.items():
                if k == "first":
                    g[k] = min(x for x in (g[k], v) if x) if g[k] or v else None
                elif k == "last":
                    g[k] = max(x for x in (g[k], v) if x) if g[k] or v else None
                elif k == "networks":
                    g[k] = sorted(set(g[k]) | set(v))
                elif k == "_rec":
                    g[k] = list(dict.fromkeys((g.get(k) or []) + list(v)))[:REC_LIMIT]
                elif isinstance(v, int) and not isinstance(v, bool) and k not in ("user", "application"):
                    g[k] = (g[k] or 0) + v
        g["instances"] += 1
        if session:
            g["sessions"] += 1
            g["user"] = f"({g['sessions']:,} logon session{'' if g['sessions'] == 1 else 's'})"
    return out


def srum_section(recs: dict, resolve) -> dict:
    def user(sid):
        return (resolve(sid)["name"] or sid) if sid and str(sid).startswith("S-1-") else unresolved(sid)

    def unresolved(v):
        # srum_parser.py leaves an id with no SruDbIdMapTable name as the number. Ids 1 (app) and 2 (user) have
        # no IdBlob on every database here: id 1 is the record that belongs to no application (all of Network
        # Connectivity, and in Network Data Usage a per-interface total >= the sum of all named applications).
        if v == "1":
            return "(SRUM id 1: no application -- interface / system total)"
        if v == "2":
            return "(SRUM id 2: no user)"
        return f"(SRUM id {v}, unresolved)" if isinstance(v, str) and v.isdigit() else v
    for a in recs.get("_srum_apps", []) + recs.get("_srum_net_apps", []):
        a["total_row"] = a["application"] == "1"
        a["application"] = unresolved(a["application"])
    apps = [{**a, "user": user(a["user"]), "total": sum(x or 0 for x in (a["fg_read"], a["fg_written"], a["bg_read"], a["bg_written"]))}
            for a in _fold_ownproc(recs.get("_srum_apps", []))]
    net = [{**a, "user": user(a["user"]), "total": (a["sent"] or 0) + (a["received"] or 0)}
           for a in _fold_ownproc(recs.get("_srum_net_apps", []))]
    apps.sort(key=lambda a: (-a["total"], -(a["fg_cycles"] or 0), _tie(a)))
    net.sort(key=lambda a: (-a["total"], _tie(a)))
    networks = sorted(recs.get("_srum_networks", []), key=lambda n: (n["last"] or "", _tie(n)), reverse=True)
    timeline = sorted(({**a, "user": user(a["user"]), "application": unresolved(a["application"])}
                       for a in recs.get("_srum_timeline", [])), key=lambda a: (-(a["duration_ms"] or 0), _tie(a)))
    push = sorted(({**a, "user": user(a["user"]), "application": unresolved(a["application"])}
                   for a in recs.get("_srum_push", [])), key=lambda a: (a["last"] or "", _tie(a)), reverse=True)
    energy = []
    for e in recs.get("_srum_energy", []):
        nums = [v for k, v in e.items() if k not in ("recorded", "event_timestamp", "long_term", "state_transition", "_rec")]
        energy.append({**rec(e), **e, "all_zero": all(v in (None, "0") for v in nums)})
    energy.sort(key=lambda e: (e["recorded"] or "", _tie(e)), reverse=True)

    def per_app(key, sort="last"):
        return sorted(({**a, "user": user(a["user"]), "application": unresolved(a["application"])}
                       for a in recs.get(key, [])), key=lambda a: (a[sort] or "", _tie(a)), reverse=True)
    sdp = {"volumes": [], "disks": [], "cpu": []}
    # Oldest first: a disk keeps its earliest AppId, and every build lists them in one order.
    for a in sorted(recs.get("_srum_sdp", []), key=lambda a: (a["first"] or "", _tie(a))):
        if a["table"] == "sdp_volume":
            # AppId is `<volume GUID>\t<drive letter>\t<label>\t<n>`.
            guid, letter, label = ((a["application"] or "").split("\t") + ["", "", ""])[:3]
            sdp["volumes"].append({**a, "guid": guid, "volume": f"{letter}:" if letter else label or None})
        elif a["table"] == "sdp_physical_disk":
            # The AppId is a new GUID every few records (24 for one disk on TESTDC02), so disks are grouped by size.
            d = next((d for d in sdp["disks"] if d["size"] == a["size"]), None)
            if d is None:
                sdp["disks"].append({**a, "ids": 1})
            else:
                d.update(records=d["records"] + a["records"], ids=d["ids"] + 1,
                         first=min(d["first"] or "", a["first"] or "") or None, last=max(d["last"] or "", a["last"] or "") or None)
        else:
            sdp["cpu"].append(a)
    return {"apps": apps, "net_apps": net, "networks": networks, "timeline": timeline, "push": push, "energy": energy,
            "vfuprov": per_app("_srum_vfuprov"), "estimation": per_app("_srum_estimation"),
            "tagged": per_app("_srum_tagged"), "sdp": sdp}


_THIS_PC_PART = re.compile(r"\{(" + "|".join(re.escape(g) for g in THIS_PC_FOLDERS) + r")\}", re.I)
_NEW_FOLDER = re.compile(r"^New folder(?: \(\d+\))?$", re.I)
_SHELLBAG_DRIVE = re.compile(r"^\\\{My Computer\}\\([A-Za-z]):\\?(.*)$")


def shellbags_section(recs: dict) -> list[dict]:
    """One row per BagMRU value. "Last interacted" is the holding key's last
    write, which dates only MRU position 0 (shellbags_parser.py's timestamp);
    the folder's own times come from its shell item. Windows 10's "This PC"
    folders that records written before their names were known still show as
    GUIDs get their names."""
    rows = []
    for r in recs.get("shellbag", []):
        d = r["data"]
        path = _THIS_PC_PART.sub(lambda m: "{" + THIS_PC_FOLDERS[m.group(1).lower()] + "}", d.get("path") or "")
        hive = Path((r.get("source_path") or "").replace("\\", "/")).name.lower()
        drive = re.search(r"\\([A-Za-z]):\\?", path)
        rows.append({**rec(r), 
            "user": r.get("user"), "path": path, "kind": d.get("item_kind"),
            "hive": "UsrClass.dat" if hive == "usrclass.dat" else "NTUSER.DAT" if hive == "ntuser.dat" else hive or None,
            "last_interacted": r.get("timestamp") if r.get("timestamp_desc") == "Key Last Written" else None,
            "key_time": d.get("key_last_write_time") or d.get("bagmru_key_last_write"),
            "mru_position": d.get("mru_position"),
            "created": d.get("created"), "modified": d.get("modified"), "accessed": d.get("accessed"),
            "remote": d.get("item_kind") == "network_location" or "{Network}" in path or path.startswith("\\\\")
                      or bool(drive and drive.group(1).upper() != "C"),
        })
    rows.sort(key=lambda x: ((x["user"] or "").lower(), x["path"].lower()))
    return rows


def shellbags_on_disk(name: str, db: Path, recs: dict, host: dict) -> None:
    """Each ShellBag folder on the Windows volume (\\{My Computer}\\C:\\...) looked up in its $MFT: row["disk"] =
    "yes" (a live entry at that path), "deleted" (only deleted entries) or "no" (none: the folder is gone and its
    record reused, or it was never on this volume's $MFT -- removable media given the same letter). Left unset with
    no $MFT, for other drives and the drive's root. SYSVOL\\sysvol\\<domain> is the junction to SYSVOL\\domain (as
    _fs_key). row["new_folder"]: named "New folder" (Explorer's name for a folder just made, usually renamed at once:
    not being on disk says little). A ShellBag outlives its folder: on TESTFS02 one user's
    C:\\Users\\Public\\snapshot and its subfolders were in ShellBags only, with snapshot.zip beside them."""
    system = next((r["data"].get("system_drive") for rs in recs.values() if isinstance(rs, list) for r in rs
                   if isinstance(r, dict) and isinstance(r.get("data"), dict) and r["data"].get("system_drive")), None) or "C:"
    keys = {}
    for row in host["shellbags"]:
        m = _SHELLBAG_DRIVE.match(row["path"])
        if m and m.group(1).upper() + ":" == system.upper() and m.group(2).strip("\\"):
            key = _FS_SYSVOL.sub(lambda m: "windows\\sysvol\\domain\\", m.group(2).strip("\\").lower() + "\\").rstrip("\\")
            keys.setdefault(key, []).append(row)
    if not keys or not recs.get("_mft_entries") or duckdb is None:
        return
    try:
        con = duckdb.connect(str(db), read_only=True)
        limit_duckdb(con)
        try:
            found = dict((k, (live, deleted)) for k, live, deleted in con.execute(
                "with m as (select lower(replace(json_extract_string(data['full_path'], '$'), '/', '\\')) k, "
                "json_extract_string(data['is_deleted'], '$') = 'true' d from records where artifact_type = 'mft_entry' "
                "and coalesce(computer_name, ?) = ? and json_extract_string(data['volume'], '$') is null) "
                "select k, bool_or(not d), bool_or(d) from m where k in (select unnest(?)) group by k",
                [db.parent.name, name, list(keys)]).fetchall())
        finally:
            con.close()
    except Exception as exc:  # noqa: BLE001 -- the page shows its rows without it
        print(f"case_report.py: ShellBag folders not looked up for {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return
    for key, rows in keys.items():
        live, deleted = found.get(key, (False, False))
        for row in rows:
            row["disk"] = "yes" if live else "deleted" if deleted else "no"
            row["new_folder"] = bool(_NEW_FOLDER.match(row["path"].rsplit("\\", 1)[-1]))


__all__ = [
    'RAN_SOURCES',
    'VISIT_LIMIT',
    'WRITABLE_EXTENSIONS',
    'WRITABLE_PER_FOLDER',
    '_ACTIVITY_TYPES',
    '_FILE_TOKEN',
    '_FS_BAD',
    '_FS_COMMAND',
    '_FS_EXT',
    '_FS_SHORT',
    '_FS_SYSVOL',
    '_KNOWN_FOLDERS',
    '_OWNPROC',
    '_PATH_ENV',
    '_PATH_PREFIX',
    '_PROFILE_USER',
    '_SESSION_SID',
    '_fold_ownproc',
    '_fs_key',
    '_fs_paths',
    '_known_folder',
    '_profile_user',
    '_timeline_app',
    '_volume_path',
    'browser_section',
    'file_history_section',
    'file_url_path',
    'jumplist_section',
    'lnk_section',
    'recent_section',
    'recyclebin_section',
    'shellbags_section',
    'shellbags_on_disk',
    'srum_section',
    'store_copies_section',
    'timeline_section',
    'userassist_section',
    'feature_usage_section',
    'writable_section',
]
