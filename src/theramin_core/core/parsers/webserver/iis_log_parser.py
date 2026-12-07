#!/usr/bin/env python3
r"""
iis_log_parser.py
===================
IIS request logs (W3C, u_ex*.log) and HTTP.sys error logs (httperr*.log),
on whichever drive they are:

  - Where: each site's log folder from web_roots_parser.py's web_log
    records (applicationHost.config <logFile directory>, the per-site
    W3SVC<id> folder), folders given by hand, and every file with a log
    file's name in each volume's $MFT (moved folders, old locations,
    deleted logs). A file is read as W3C only when its first line is
    IIS's or HTTP.sys's #Software: line. --scan-dir: every file in a
    folder and all its subfolders whose first line is, whatever its name.
  - When: --since/--until, or by default from 30 days before the first
    web content file that stands out (the case summary's Web server files
    signals, web_file_signals() below) to the newest entry; with no such
    file, the last 30 days before the newest log file. Files whose $MFT
    times fall outside the window are not opened.
  - What: requests that stand out are kept (stands_out()); every request
    is counted per file and day. Every request for a file that stands out
    is kept, and then every request from a client IP that made one.
    --all-requests keeps every request in the window.

W3C as IIS writes it: a #Fields: line names the columns, written again
after each restart; spaces in values are written as '+'; times are UTC.
Field handling cross-checked with Plaso's text_plugins/iis.py (Apache-2.0).
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import unquote

try:
    from theramin_core.core import term_colour
except ImportError:  # a standalone copy: plain messages
    term_colour = None

log = logging.getLogger("iis_log_parser")
SOURCE_TOOL = "iis_log_parser.py"

# Names IIS (u_ex/ex W3C, u_in/in IIS, u_nc/nc NCSA, u_extend<N> for MaxSize) and HTTP.sys give their log files.
LOG_NAME = re.compile(r"^(u_)?(ex|in|nc)\d{4,8}\.log$|^(u_)?extend\d+\.log$|^httperr\d+\.log$", re.I)
_IIS_SOFTWARE = "#Software: Microsoft Internet Information Services"
_HTTPERR_SOFTWARE = "#Software: Microsoft HTTP API"
_HEADS = (_IIS_SOFTWARE.encode(), _HTTPERR_SOFTWARE.encode())
_W3SVC = re.compile(r"^W3SVC(\d+)$", re.I)
_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}$"), re.compile(r"^\d{2}:\d{2}:\d{2}(\.\d+)?$")

# Web content: scripts IIS (and PHP/Java/ColdFusion handlers) run, and web.config, which can add handlers.
WEB_FILE = re.compile(r"\.(aspx|ashx|asmx|asp|asa|cshtml|vbhtml|php|phtml|jsp|jspx|cfm)$|(^|\\)web\.config$")
WEB_FAMILY = {"aspx": "ASP.NET", "ashx": "ASP.NET", "asmx": "ASP.NET", "cshtml": "ASP.NET", "vbhtml": "ASP.NET",
              "asp": "classic ASP", "asa": "classic ASP", "php": "PHP", "phtml": "PHP", "jsp": "Java", "jspx": "Java",
              "cfm": "ColdFusion"}
# Looked at when there are no web_root records: IIS's default site, Exchange 2013+'s web folders,
# SharePoint 2013/2016+ LAYOUTS, on the Windows volume.
WEB_DEFAULT_ROOTS = [
    ("iis_default", "IIS default web root", "inetpub\\wwwroot"),
    ("exchange", "Exchange v15 FrontEnd\\HttpProxy", "Program Files\\Microsoft\\Exchange Server\\V15\\FrontEnd\\HttpProxy"),
    ("exchange", "Exchange v15 ClientAccess", "Program Files\\Microsoft\\Exchange Server\\V15\\ClientAccess"),
    ("sharepoint", "SharePoint 16 LAYOUTS", "Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\16\\TEMPLATE\\LAYOUTS"),
    ("sharepoint", "SharePoint 15 LAYOUTS", "Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\15\\TEMPLATE\\LAYOUTS"),
]
# IIS's default log folder (IIS_schema.xml, system.applicationHost/sites logFile directory), when there are no web_log records.
DEFAULT_LOG_DIR = "inetpub\\logs\\LogFiles"

SCRIPT_EXT = {"aspx", "ashx", "asmx", "asp", "asa", "cshtml", "vbhtml", "php", "phtml", "jsp", "jspx", "cfm", "cgi", "pl", "py", "exe", "dll"}
STATIC_EXT = {"css", "js", "png", "jpg", "jpeg", "gif", "ico", "svg", "woff", "woff2", "ttf", "eot", "map", "bmp", "webp"}
TOOL_AGENT = re.compile(r"curl|wget|python|go-http-client|libwww|sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|ffuf|nuclei|"
                        r"wpscan|feroxbuster|httpx|powershell|winhttp|java/|okhttp|axios|scrapy", re.I)
QUERY_SIGNS = re.compile(r"cmd=|exec|powershell|whoami|cmd\.exe|/bin/|\.\./|%2e%2e|<script|%3cscript|union[+%20]+select|"
                         r"xp_cmdshell|base64|frombase64|eval\(|system\(|wget|curl", re.I)
LONG_QUERY = 512
DEFAULT_WINDOW_DAYS = 30
DEFAULT_MAX_BYTES = 4 * 1024 ** 3
DEFAULT_MAX_ROWS = 100_000
TOP_CLIENTS = 25


def _iso(d: Optional[datetime]) -> Optional[str]:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def _dt(v: Optional[str]) -> Optional[datetime]:
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00")) if v else None
    except (ValueError, AttributeError):
        return None
    return d.replace(tzinfo=timezone.utc) if d and d.tzinfo is None else d


def web_file_signals(web: list[dict], files: int, days: Counter) -> list[list[str]]:
    """What stands out about each web content file under one web root (shared with case_report.py's Web
    server files page). `web`: dicts with full, deleted, si_created, fn_created; `files`: every file under
    the root; `days`: files under the root per creation day ("YYYY-MM-DD")."""
    families = Counter(WEB_FAMILY.get((w["full"] or "").rsplit(".", 1)[-1].lower()) for w in web)
    families.pop(None, None)
    main, n_main = families.most_common(1)[0] if families else (None, 0)
    dominant = main if n_main >= 3 and n_main >= 0.8 * sum(families.values()) else None
    out = []
    for w in web:
        family = WEB_FAMILY.get((w["full"] or "").rsplit(".", 1)[-1].lower())
        created = w.get("fn_created") or w.get("si_created")
        signals = []
        if files >= 10 and created and days.get(created[:10], 0) <= 1:
            signals.append("only file created that day")
        if dominant and family and family != dominant:
            signals.append(f"{family} in a {dominant} site")
        si, fn = _dt(w.get("si_created")), _dt(w.get("fn_created"))
        if si and fn and si < fn:
            signals.append("$SI created before $FN created")
        if w.get("deleted"):
            signals.append("deleted")
        out.append(signals)
    return out


def stands_out(row: dict) -> bool:
    """A request kept without --all-requests: anything but GET/HEAD, a server error, a script asked for with a
    query or by a method other than GET/HEAD, a tool's user agent, a long or command-like query. Static files
    answered 200/304 never are. HTTP.sys errors: all but the connection timers (Timer_*)."""
    if "s-reason" in row:
        return not (row.get("s-reason") or "").startswith("Timer_")
    method = (row.get("cs-method") or "-").upper()
    stem = (row.get("cs-uri-stem") or "").lower()
    query = row.get("cs-uri-query") or "-"
    status = row.get("sc-status") or ""
    ext = stem.rsplit(".", 1)[-1] if "." in stem.rsplit("/", 1)[-1] else ""
    if ext in STATIC_EXT and status in ("200", "304"):
        return False
    if method not in ("GET", "HEAD", "-") or status.startswith("5"):
        return True
    if ext in SCRIPT_EXT and query != "-":
        return True
    if TOOL_AGENT.search(row.get("cs(User-Agent)") or ""):
        return True
    return query != "-" and (len(query) > LONG_QUERY or bool(QUERY_SIGNS.search(unquote(query))))


def _split_drive(path: str) -> tuple[Optional[str], str]:
    m = re.match(r"^([A-Za-z]):\\?(.*)$", path.replace("/", "\\"))
    return (m.group(1).upper() + ":", m.group(2).strip("\\")) if m else (None, path.strip("\\"))


def _read_jsonl(path) -> Iterable[dict]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def _roots(web_records: list[dict], system_drive: str) -> list[dict]:
    """Web roots (drive, lower-case volume path) and each IIS site's URL prefixes, from web_root records."""
    roots = []
    for r in web_records:
        at, d = r.get("artifact_type") or "", r.get("data") or {}
        if not at.startswith("web_root:") or not d.get("drive"):
            continue
        app, vdir = d.get("application_path") or "/", d.get("virtual_directory_path") or "/"
        url = "/".join(x.strip("/") for x in (app, vdir) if x.strip("/"))
        roots.append({"drive": d["drive"], "prefix": (d.get("volume_path") or "").lower().strip("\\"), "site_id": d.get("site_id"),
                      "volume_path": (d.get("volume_path") or "").strip("\\"),
                      "url": ("/" + url).lower() if url else "", "source": d.get("source")})
    if not roots:
        roots = [{"drive": system_drive, "prefix": p.lower(), "volume_path": p, "site_id": None, "url": None, "source": s}
                 for s, _, p in WEB_DEFAULT_ROOTS]
    return [r for r in roots if r["prefix"]]


def _log_folders(web_records: list[dict], extra_dirs: list[str], scan_dirs: Optional[list[str]] = None) -> list[dict]:
    """Log folders from web_log records (where IIS was told to write), --log-dir and --scan-dir."""
    out = []
    for r in web_records:
        at, d = r.get("artifact_type") or "", r.get("data") or {}
        if at.startswith("web_log:"):
            out.append({"drive": d.get("drive"), "folder": d.get("volume_path"), "path": d.get("path") or d.get("path_as_written"),
                        "source": d.get("source"), "site_id": d.get("site_id"), "name": d.get("name"),
                        "enabled": d.get("enabled"), "log_target": d.get("log_target"), "from": "config"})
    for x in extra_dirs:
        drive, folder = _split_drive(x)
        out.append({"drive": drive, "folder": folder, "path": x, "source": "given", "site_id": None, "name": None, "from": "given"})
    for x in scan_dirs or []:
        drive, folder = _split_drive(x)
        out.append({"drive": drive, "folder": folder, "path": x, "source": "scan", "site_id": None, "name": None, "from": "given",
                    "scan": True})
    return out


def scan_mft(mft_files: list, roots: list[dict], system_drive: str) -> tuple[list[dict], dict]:
    """One pass over $MFT JSONL: every file with a log file's name, and for each web root its file count, files
    per creation day and web content files."""
    logs: list[dict] = []
    found: dict = defaultdict(lambda: {"files": 0, "days": Counter(), "web": []})
    by_drive: dict = defaultdict(list)
    for r in roots:
        by_drive[r["drive"]].append(r["prefix"])
    needles = {p.replace("\\", "/") for r in roots for p in [r["prefix"]]} | {".log"}
    for path in mft_files:
        for line_no, line in enumerate(open(path, encoding="utf-8", errors="replace")):
            low = line.lower()
            if '"mft_entry"' not in low or not any(n in low for n in needles):
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            d = rec.get("data") or {}
            if d.get("is_directory") is True:
                continue
            full = (d.get("full_path") or "").replace("/", "\\")
            drive = d.get("volume") or system_drive
            p = full.lower()
            name = full.rsplit("\\", 1)[-1]
            if LOG_NAME.match(name):
                logs.append({"drive": drive, "path": full, "size": d.get("file_size"), "created": d.get("si_created"),
                             "modified": d.get("si_modified"), "deleted": d.get("is_deleted") is True, "from": "mft"})
            for prefix in by_drive.get(drive, ()):
                if p == prefix or p.startswith(prefix + "\\"):
                    f = found[(drive, prefix)]
                    f["files"] += 1
                    created = d.get("fn_created") or d.get("si_created")
                    f["days"][(created or "")[:10]] += 1
                    if WEB_FILE.search(p):
                        f["web"].append({"full": full, "deleted": d.get("is_deleted") is True,
                                         "si_created": d.get("si_created"), "fn_created": d.get("fn_created")})
    flagged = []
    for (drive, _prefix), f in found.items():
        for w, signals in zip(f["web"], web_file_signals(f["web"], f["files"], f["days"])):
            if signals:
                flagged.append({"drive": drive, "path": w["full"], "created": w.get("fn_created") or w.get("si_created"),
                                "signals": signals})
    return logs, {"flagged": flagged}


def _is_w3c(item) -> bool:
    """The file's first line is IIS's or HTTP.sys's #Software: line."""
    try:
        with item.open("rb") as fh:
            return fh.read(max(map(len, _HEADS))).startswith(_HEADS)
    except OSError:
        return False


class _Progress:
    """--progress: one stderr line rewritten in place -- files checked while scanning, then a bar while reading."""

    def __init__(self, on: bool):
        self.on, self.last, self.shown = on, 0.0, False
        self.checked = self.found = 0

    def _show(self, text: str, force: bool = False) -> None:
        now = time.monotonic()
        if self.on and (force or now - self.last >= 0.2):
            self.last, self.shown = now, True
            sys.stderr.write("\r" + text[:79].ljust(79))
            sys.stderr.flush()

    def checked_file(self, found: bool, force: bool = False) -> None:
        self.checked += not force
        self.found += found
        self._show(f"Checking files: {self.checked:,} checked, {self.found:,} IIS/HTTP.sys logs", force)

    def reading(self, done: int, total: int, name: str, force: bool = False) -> None:
        frac = min(done / total, 1.0) if total else 1.0
        base = re.split(r"[\\/]", name)[-1][:22]
        self._show(f"Reading logs [{'#' * int(frac * 25):<25}] {frac:4.0%} {done / 1e6:,.0f}/{total / 1e6:,.0f} MB {base}", force)

    def end(self) -> None:
        if self.shown:
            sys.stderr.write("\n")
            sys.stderr.flush()
            self.shown = False


def _wanted(item, scan: bool) -> bool:
    """A subfolder to look in: a W3SVC<id> or HTTPERR one, or any (not a link) when scanning."""
    if scan:
        return not item.is_symlink() and item.is_dir()
    return item.is_dir() and bool(_W3SVC.match(item.name) or item.name.upper() in ("HTTPERR", "W3SVC"))


def _log_file(item, scan: bool, tick=None) -> bool:
    """A log file by its name, or by its first line when scanning (tick(found) per file checked)."""
    if scan:
        if item.is_symlink() or not item.is_file():
            return False
        found = _is_w3c(item)
        if tick:
            tick(found)
        return found
    return item.is_file() and bool(LOG_NAME.match(item.name))


def _list_folder(root, folder: str, scan: bool = False, tick=None) -> list[dict]:
    """A log folder's files read from the filesystem (no $MFT for its volume), each W3SVC<id> subfolder too (every
    subfolder when scanning)."""
    out: list[dict] = []
    base = root.joinpath(*[x for x in folder.split("\\") if x]) if folder else root
    try:
        if not base.is_dir():
            return out
        items = list(base.iterdir())
    except OSError:
        return out
    for item in items:
        try:
            if _wanted(item, scan):
                out += _list_folder(root, f"{folder}\\{item.name}" if folder else item.name, scan, tick)
            elif _log_file(item, scan, tick):
                st = item.stat()
                birth = getattr(st, "st_birthtime", None)
                out.append({"path": f"{folder}\\{item.name}" if folder else item.name, "size": st.st_size,
                            "created": _iso(datetime.fromtimestamp(birth, tz=timezone.utc)) if birth else None,
                            "modified": _iso(datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)), "deleted": False, "from": "folder"})
        except (OSError, ValueError, OverflowError):
            continue
    return out


def _list_local(base: Path, scan: bool = False, tick=None) -> list[dict]:
    """A --log-dir or --scan-dir given as a local path: its log files and those of its W3SVC<id>/HTTPERR subfolders
    (every subfolder when scanning)."""
    out: list[dict] = []
    try:
        items = list(base.iterdir()) if base.is_dir() else []
    except OSError:
        return out
    for item in items:
        try:
            if _wanted(item, scan):
                out += _list_local(item, scan, tick)
            elif _log_file(item, scan, tick):
                st = item.stat()
                out.append({"path": str(item), "size": st.st_size, "created": None, "deleted": False, "from": "folder",
                            "modified": _iso(datetime.fromtimestamp(st.st_mtime, tz=timezone.utc))})
        except (OSError, ValueError, OverflowError):
            continue
    return out


def _open(volume_roots: dict, drive: Optional[str], path: str):
    if drive is None:
        p = Path(path)
        return p if p.is_file() else None
    root = volume_roots.get(drive)
    if root is None:
        return None
    return root.joinpath(*[x for x in path.split("\\") if x])


def _site_id(path: str) -> Optional[str]:
    parts = re.split(r"[\\/]", path)
    m = _W3SVC.match(parts[-2]) if len(parts) > 1 else None
    return m.group(1) if m else None


def read_w3c(fh) -> Iterable[tuple[int, Optional[str], dict]]:
    """(line number, kind, fields) per entry; kind "iis" or "httperr" from the #Software: line, None before one.
    Entries before any #Fields: line, or with a different number of values, come back with fields {}."""
    names: Optional[list[str]] = None
    kind: Optional[str] = None
    date = None
    for n, raw in enumerate(fh, 1):
        line = raw.rstrip(b"\r\n").decode("utf-8", "replace")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                names = line[8:].split()
            elif line.startswith("#Date:"):
                date = line[6:].strip()[:10]
            elif line.startswith(_IIS_SOFTWARE):
                kind = "iis"
            elif line.startswith(_HTTPERR_SOFTWARE):
                kind = "httperr"
            continue
        values = line.split(" ")
        if names is None or len(values) != len(names):
            yield n, kind, {}
            continue
        row = dict(zip(names, values))
        if "date" not in row and date:
            row["date"] = date
        yield n, kind, row


def _row_time(row: dict) -> Optional[datetime]:
    d, t = row.get("date") or "", row.get("time") or ""
    if not (_TIME[0].match(d) and _TIME[1].match(t)):
        return None
    try:
        return datetime.fromisoformat(f"{d}T{t}").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _status_class(status: str) -> str:
    return status[0] + "xx" if status[:1].isdigit() else "-"


class _Mapper:
    """Request URL -> the file it names, by the site's virtual directories (longest URL prefix wins)."""

    def __init__(self, roots: list[dict], flagged: list[dict]):
        self.sites: dict = defaultdict(list)
        for r in roots:
            if r["site_id"] is not None and r["url"] is not None:
                self.sites[str(r["site_id"])].append(r)
        for v in self.sites.values():
            v.sort(key=lambda r: -len(r["url"]))
        self.flagged = {(f["drive"], f["path"].lower()) for f in flagged}
        self.flagged_names = {f["path"].rsplit("\\", 1)[-1].lower() for f in flagged}

    def path(self, site_id: Optional[str], stem: str) -> Optional[tuple[str, str]]:
        stem = unquote(stem or "")
        low = stem.lower()
        for r in self.sites.get(site_id or "", ()):
            if low == r["url"] or low.startswith(r["url"] + "/") or not r["url"]:
                rest = stem[len(r["url"]):].strip("/").replace("/", "\\")
                return r["drive"], (r["volume_path"] + "\\" + rest) if rest else r["volume_path"]
        return None

    def is_flagged(self, site_id: Optional[str], stem: str) -> bool:
        mapped = self.path(site_id, stem)
        if mapped is not None:
            return (mapped[0], mapped[1].lower()) in self.flagged
        return unquote(stem or "").rsplit("/", 1)[-1].lower() in self.flagged_names


def _file_record(f: dict, computer_name, data: dict) -> dict:
    t = f.get("modified")
    return {"timestamp": t, "timestamp_desc": "Content Modification Time" if t else None, "kind": "config",
            "artifact_type": "iis_log_file", "computer_name": computer_name, "user": None, "source_tool": SOURCE_TOOL,
            "source_path": f["display"], "data": data}


def _request_record(f: dict, kind: str, line: int, row: dict, ts: datetime, mapped, computer_name) -> dict:
    data = dict(row)
    data.update({"log_file": f["display"], "line": line, "site_id": f.get("site_id")})
    if f.get("drive"):
        data["volume"] = f["drive"]
    if mapped:
        data["mapped_path"] = f"{mapped[0]}\\{mapped[1]}"
    return {"timestamp": _iso(ts), "timestamp_desc": "Content Modification Time", "kind": "event",
            "artifact_type": "iis_request" if kind == "iis" else "httperr_entry", "computer_name": computer_name,
            "user": None if (row.get("cs-username") or "-") == "-" else row.get("cs-username"), "source_tool": SOURCE_TOOL,
            "source_path": f["display"], "data": data}


def run(volume_roots: Optional[dict] = None, web_records: Optional[list[dict]] = None, mft_files: Optional[list] = None,
        log_dirs: Optional[list[str]] = None, since: Optional[str] = None, until: Optional[str] = None,
        scan_dirs: Optional[list[str]] = None, progress: bool = False,
        window_days: int = DEFAULT_WINDOW_DAYS, all_requests: bool = False, max_bytes: int = DEFAULT_MAX_BYTES,
        max_rows: int = DEFAULT_MAX_ROWS, computer_name: Optional[str] = None) -> tuple[list[dict], dict]:
    volume_roots = {k.upper(): v for k, v in (volume_roots or {}).items()}
    web_records = web_records or []
    system_drive = next((r["data"].get("system_drive") for r in web_records if (r.get("data") or {}).get("system_drive")), None) or "C:"
    if "SYSVOL" in volume_roots:  # the Windows volume, when nothing gave it a letter
        volume_roots.setdefault(system_drive, volume_roots.pop("SYSVOL"))
    stats: dict = {"ok": False, "volumes": sorted(volume_roots), "system_drive": system_drive, "mft_read": bool(mft_files),
                   "problems": []}
    roots = _roots(web_records, system_drive)
    folders = _log_folders(web_records, log_dirs or [], scan_dirs)
    prog = _Progress(progress)
    if not any(f["from"] == "config" or f.get("scan") for f in folders):
        folders.append({"drive": system_drive, "folder": DEFAULT_LOG_DIR, "path": f"{system_drive}\\{DEFAULT_LOG_DIR}",
                        "source": "iis_default", "site_id": None, "name": None, "from": "default"})

    flagged: list[dict] = []
    files: dict = {}
    mft_drives: set = set()
    if mft_files:
        mft_logs, extra = scan_mft(mft_files, roots, system_drive)
        flagged = extra["flagged"]
        for f in mft_logs:
            files[(f["drive"], f["path"].lower())] = f
        for path in mft_files:
            for rec in _read_jsonl(path):
                mft_drives.add((rec.get("data") or {}).get("volume") or system_drive)
                break
    stats["flagged_web_files"] = len(flagged)

    # Folders whose volume has no $MFT here: listed from the filesystem. Each folder: found or why not.
    folder_status = []
    for fo in folders:
        drive, folder = fo["drive"], (fo["folder"] or "")
        status = "found"
        if fo["source"] == "exchange":
            status = "not read (Exchange's own logs)"
        elif drive is None and fo["from"] != "given":
            status = "path not worked out"
        elif drive is not None and drive not in volume_roots and drive not in mft_drives:
            status = "volume not in the image"
        listed = []
        if status == "found":
            if drive in mft_drives and not (fo.get("scan") and drive in volume_roots):
                listed = [f for (dv, p), f in files.items() if dv == drive and (p == folder.lower() or p.startswith(folder.lower() + "\\"))]
            elif drive is None:
                listed = _list_local(Path(fo["path"]), bool(fo.get("scan")), prog.checked_file)
                for f in listed:
                    files.setdefault((None, f["path"]), {**f, "drive": None})
            else:
                root = volume_roots.get(drive)
                listed = _list_folder(root, folder, bool(fo.get("scan")), prog.checked_file) if root is not None else []
                for f in listed:
                    files.setdefault((drive, f["path"].lower()), {**f, "drive": drive})
            if not listed:
                status = "no log files"
        folder_status.append({**fo, "status": status, "files": len(listed)})
    stats["log_folders"] = folder_status
    if prog.shown:
        prog.checked_file(False, force=True)
        prog.end()
    for fo in folder_status:
        if fo["status"] == "volume not in the image" and fo["from"] in ("config", "given"):
            stats["problems"].append(f"log folder {fo['path']} is on {fo['drive']}, which isn't in the image: its logs weren't read")
    in_config = [fo for fo in folder_status if fo["from"] == "config" and fo["status"] not in ("not read (Exchange's own logs)",)]
    for f in files.values():
        p = f["path"].lower()
        f["in_config_folder"] = any(fo["drive"] == f["drive"] and fo["folder"] and
                                    (p.startswith((fo["folder"] or "").lower() + "\\")) for fo in in_config)
        f["display"] = f"{f['drive']}\\{f['path']}" if f.get("drive") else f["path"]
        f["site_id"] = _site_id(f["path"])

    # The window.
    newest = max((_dt(f.get("modified")) for f in files.values() if f.get("modified")), default=None)
    w_since, w_until = _dt(since), _dt(until)
    for given, got, name in ((since, w_since, "since"), (until, w_until, "until")):
        if given and got is None:
            stats["problems"].append(f"--{name} {given!r} isn't an ISO 8601 time: ignored")
    if w_since or w_until:
        basis = "given"
    elif flagged:
        first = min(flagged, key=lambda x: _dt(x["created"]) or datetime.max.replace(tzinfo=timezone.utc))
        w_since = (_dt(first["created"]) or newest or datetime.now(timezone.utc)) - timedelta(days=window_days)
        basis = f"{window_days} days before {first['drive']}\\{first['path']} was created ({first['created']}; {', '.join(first['signals'])})"
    elif newest:
        w_since = newest - timedelta(days=window_days)
        basis = f"the last {window_days} days of logs (no web content file stands out)"
    else:
        basis = "every entry (no file times)"
    stats.update(window_since=_iso(w_since), window_until=_iso(w_until), window_basis=basis)

    mapper = _Mapper(roots, flagged)
    records: list[dict] = []
    kept: set = set()
    pivot_ips: Counter = Counter()
    bytes_read = 0
    capped = None
    order = sorted(files.values(), key=lambda f: _dt(f.get("modified")) or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    readable = []
    for f in order:
        modified, created = _dt(f.get("modified")), _dt(f.get("created"))
        reason = None
        if f.get("deleted"):
            reason = "deleted"
        elif w_since and modified and modified < w_since:
            reason = "before the window"
        elif w_until and created and created > w_until:
            reason = "after the window"
        elif capped:
            reason = capped
        elif bytes_read + (f.get("size") or 0) > max_bytes:
            capped = reason = f"over the {max_bytes:,}-byte limit"
        f["reason"] = reason
        if reason is None:
            bytes_read += f.get("size") or 0
            readable.append(f)

    def read(f: dict, pivot: bool) -> None:
        nonlocal capped
        handle = _open(volume_roots, f.get("drive"), f["path"])
        if handle is None:
            f["reason"] = "volume not available"
            return
        try:
            fh = handle.open("rb")
        except OSError as exc:
            f["reason"] = f"could not open: {exc}"
            stats["problems"].append(f"{f['display']}: could not open: {exc}")
            return
        with fh:
            head = fh.readline()
            if not head.startswith((_IIS_SOFTWARE.encode(), _HTTPERR_SOFTWARE.encode())):
                f["reason"] = "not a W3C log (first line isn't IIS's or HTTP.sys's #Software:)"
                return
            fh.seek(0)
            if not pivot:
                f.update(read=True, entries=0, malformed=0, in_window=0, kept=0, first=None, last=None,
                         days=defaultdict(lambda: {"requests": 0, "kept": 0, "status": Counter(), "methods": Counter()}),
                         clients=Counter())
            for n, kind, row in read_w3c(fh):
                if not pivot and n % 5000 == 0:
                    prog.reading(done_bytes + fh.tell(), total_bytes, f["path"])
                if not row:
                    if not pivot:
                        f["malformed"] += 1
                    continue
                ts = _row_time(row)
                if ts is None:
                    if not pivot:
                        f["malformed"] += 1
                    continue
                if (w_since and ts < w_since) or (w_until and ts > w_until):
                    if not pivot:
                        f["entries"] += 1
                    continue
                key = (f["display"], n)
                if pivot:
                    if key not in kept and row.get("c-ip") in pivot_ips and len(records) < max_rows:
                        kept.add(key)
                        records.append(_request_record(f, kind or "iis", n, row, ts, mapper.path(f["site_id"], row.get("cs-uri-stem")), computer_name))
                        f["kept"] += 1
                    continue
                f["entries"] += 1
                f["in_window"] += 1
                stamp = _iso(ts)
                f["first"] = min(f["first"] or stamp, stamp)
                f["last"] = max(f["last"] or stamp, stamp)
                day = f["days"][stamp[:10]]
                day["requests"] += 1
                day["status"][_status_class(row.get("sc-status") or "")] += 1
                day["methods"][(row.get("cs-method") or "-").upper()] += 1
                if row.get("c-ip"):
                    f["clients"][row["c-ip"]] += 1
                hit = kind != "httperr" and bool(flagged) and mapper.is_flagged(f["site_id"], row.get("cs-uri-stem"))
                if hit and row.get("c-ip"):
                    pivot_ips[row["c-ip"]] += 1
                if all_requests or hit or stands_out(row):
                    if len(records) >= max_rows:
                        capped = capped or f"over the {max_rows:,}-row limit"
                        continue
                    kept.add(key)
                    records.append(_request_record(f, kind or "iis", n, row, ts, mapper.path(f["site_id"], row.get("cs-uri-stem")), computer_name))
                    f["kept"] += 1
                    day["kept"] += 1

    done_bytes, total_bytes = 0, sum(f.get("size") or 0 for f in readable)
    for f in readable:
        prog.reading(done_bytes, total_bytes, f["path"])
        try:
            read(f, pivot=False)
        except OSError as exc:
            f["reason"] = f"read failed: {exc}"
            stats["problems"].append(f"{f['display']}: read failed: {exc}")
        done_bytes += f.get("size") or 0
    if readable:
        prog.reading(done_bytes, total_bytes, "", force=True)
        prog.end()
    if pivot_ips and not all_requests:
        for f in readable:
            if f.get("read"):
                try:
                    read(f, pivot=True)
                except OSError:
                    pass
    stats["pivot_ips"] = dict(pivot_ips.most_common(TOP_CLIENTS))

    file_records = []
    for f in order:
        days = {d: {"requests": v["requests"], "kept": v["kept"], "status": dict(v["status"]), "methods": dict(v["methods"])}
                for d, v in sorted((f.get("days") or {}).items())}
        file_records.append(_file_record(f, computer_name, {
            "path": f["display"], "volume": f.get("drive"), "site_id": f["site_id"], "size": f.get("size"), "created": f.get("created"),
            "modified": f.get("modified"), "deleted": f.get("deleted", False), "found_by": f.get("from"),
            "in_config_folder": f.get("in_config_folder"), "read": bool(f.get("read")), "not_read_because": f.get("reason") if not f.get("read") else None,
            "entries": f.get("entries"), "in_window": f.get("in_window"), "kept": f.get("kept"), "malformed": f.get("malformed"),
            "first_entry": f.get("first"), "last_entry": f.get("last"), "days": days,
            "top_clients": dict((f.get("clients") or Counter()).most_common(TOP_CLIENTS))}))
    records.sort(key=lambda r: (r["timestamp"] or "", r["source_path"], r["data"]["line"]))

    read_files = [f for f in order if f.get("read")]
    stats.update(ok=True, log_files=len(files), files_read=len(read_files), bytes_read=sum(f.get("size") or 0 for f in read_files),
                 files_skipped=dict(Counter(f["reason"].split(":")[0] for f in order if not f.get("read") and f.get("reason"))),
                 entries_in_window=sum(f.get("in_window") or 0 for f in read_files), requests_kept=len(records),
                 malformed=sum(f.get("malformed") or 0 for f in read_files), limit_hit=capped, all_requests=all_requests)
    if capped:
        stats["problems"].append(f"stopped at a limit: {capped} (raise --max-bytes/--max-rows or narrow the window)")
    if not files:
        stats["problems"].append("no IIS or HTTP.sys log files found" + ("" if mft_files else " (no $MFT given: only the configured folders were looked in)"))
    run_record = {"timestamp": None, "timestamp_desc": None, "kind": "config", "artifact_type": "iis_log_run", "computer_name": computer_name,
                  "user": None, "source_tool": SOURCE_TOOL, "source_path": None,
                  "data": {k: stats[k] for k in ("window_since", "window_until", "window_basis", "log_folders", "log_files", "files_read",
                                                 "bytes_read", "files_skipped", "entries_in_window", "requests_kept", "limit_hit",
                                                 "all_requests", "mft_read", "volumes", "flagged_web_files", "pivot_ips", "problems")}}
    return [run_record] + file_records + records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def _volume_arg(text: str) -> tuple[str, Path]:
    m = re.match(r"^([A-Za-z]):?=(.+)$", text)
    if not m:
        raise argparse.ArgumentTypeError(f"expected X:=/path, got {text!r}")
    return m.group(1).upper() + ":", Path(m.group(2))


def main() -> None:
    if term_colour:
        term_colour.install()   # on a terminal only (option 4 -> 1): the menu's colours; theramin's step log stays plain
    parser = argparse.ArgumentParser(description="IIS (W3C) and HTTP.sys error logs on any drive: requests that stand out in a window, "
                                                 "every request is counted.")
    parser.add_argument("--volume", action="append", type=_volume_arg, default=[], metavar="X:=PATH",
                        help="where a drive's files are (a mounted volume or a collection's drive folder); repeat per drive")
    parser.add_argument("--system-volume", type=Path, default=None,
                        help="the Windows volume (a mounted image), whatever its letter (web_roots' SystemRoot gives it)")
    parser.add_argument("--web-roots-jsonl", type=Path, default=None, help="web_roots_parser.py output (sites, log folders)")
    parser.add_argument("--mft-jsonl", action="append", type=Path, default=[], help="mft_parser.py output; repeat per volume")
    parser.add_argument("--log-dir", action="append", default=[], help="another folder to look in (X:\\path, or a local path)")
    parser.add_argument("--scan-dir", action="append", default=[],
                        help="a folder whose every file, in all its subfolders, is checked by its first line whatever its name "
                             "(X:\\path, or a local path)")
    parser.add_argument("--since", default=None, help="window start, ISO 8601 UTC (default: 30 days before the first web file that stands out)")
    parser.add_argument("--until", default=None, help="window end, ISO 8601 UTC (default: the newest entry)")
    parser.add_argument("--window-days", type=int, default=DEFAULT_WINDOW_DAYS)
    parser.add_argument("--all-requests", action="store_true", help="keep every request in the window, not only those that stand out")
    parser.add_argument("--progress", action="store_true", help="show files checked, then a bar while reading (stderr)")
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument("--max-rows", type=int, default=DEFAULT_MAX_ROWS)
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()
    if not args.volume and not args.system_volume and not args.log_dir and not args.scan_dir:
        parser.error("give --system-volume PATH and/or --volume X:=PATH (and/or --log-dir, --scan-dir)")

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    web_records = list(_read_jsonl(args.web_roots_jsonl)) if args.web_roots_jsonl and args.web_roots_jsonl.is_file() else []
    volumes = dict(args.volume)
    if args.system_volume:
        volumes["SYSVOL"] = args.system_volume
    records, stats = run(volumes, web_records, [p for p in args.mft_jsonl if p.is_file()], args.log_dir,
                         since=args.since, until=args.until, scan_dirs=args.scan_dir, window_days=args.window_days,
                         all_requests=args.all_requests, progress=args.progress,
                         max_bytes=args.max_bytes, max_rows=args.max_rows, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()
    print(f"{Path(sys.argv[0]).name}: window {stats['window_since'] or 'start'} to {stats['window_until'] or 'end'} ({stats['window_basis']}); "
          f"{stats['files_read']} of {stats['log_files']} log files read, {stats['requests_kept']} of {stats['entries_in_window']} "
          "requests in the window kept", file=sys.stderr)
    _summarize(len(records), stats["problems"], args.output or "stdout")


if __name__ == "__main__":
    main()
