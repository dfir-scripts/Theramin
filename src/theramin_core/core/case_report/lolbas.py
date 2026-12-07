"""The LOLBAS binaries page: the lolbas_binaries saved query (reference/queries/lolbas_binaries.sql), run on each DuckDB
file when the summary is built, with the LOLBAS catalogue's details (lolbas_catalogue.py).

Each program the catalogue lists that the execution evidence names, per host: its paths merged across sources
(Prefetch, BAM, PCA, UserAssist, Security 4688, Sysmon 1, SRUM, Amcache, Shimcache -- one path however each writes
it), whether each path is one of the catalogue's locations for it, when it ran (run evidence only: Amcache's and
Shimcache's times are not runs), Prefetch's run count, users, Amcache's SHA-1s, and the command lines with their
parents. Nothing is flagged for being listed: on real hosts 25-75 of these are ordinary Windows use. What stands out is
a binary that ran from outside its usual folders, and the command lines.

Paths are compared as C: paths: \\VOLUME{...}\\ (Prefetch) and the Windows volume's \\Device\\HarddiskVolumeN\\ (BAM,
SRUM; N is the volume most of the host's paths reach \\Windows\\ through) become C:\\, a UserAssist {FOLDERID} of the
system or program folders its path. Another volume's device path stays as written (expected: unknown).

The catalogue lists one layout per program (Office's Click-to-Run "root\\" and update staging folders, Teams' stage\\
and previous\\ aren't in it), so a path it doesn't list is also checked against usual places, theramin's rule, not
the catalogue's, and said as such on the page: the program's own install folder (the same folder below Program Files
or Program Files (x86) as a listed path: "Microsoft Office", "Microsoft"), the same per-user app folder (below
AppData\\Local, any user), the 32/64-bit twin of a listed folder (System32 and SysWOW64, Framework and Framework64:
Shimcache writes a 32-bit program's System32 path as the program asked for it), a Store app's package folder (Program
Files\\WindowsApps: WSL from the Store), and Windows' component store (WinSxS, a servicing component folder) for a
program listed under C:\\Windows. Only a path neither lists nor usual is "outside its usual folders". Measured on TESTRD-04 and
TESTWS02 before the rule: 40-60 such paths each, all Office and Teams; after it, the few left are leads (an
installer's SquirrelTemp\\Update.exe, PowerShell 7's createdump.exe).
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from theramin_core.core import lolbas_catalogue
from ._common import REC_LIMIT

QUERY = Path(__file__).resolve().parent.parent / "reference" / "queries" / "lolbas_binaries.sql"
COMMAND_LIMIT = 50          # command lines kept per binary (newest first), as the query keeps per row
COMMAND_CHARS = 2000
RUN_SOURCES = ("prefetch_run_event", "bam", "pca:app_launch", "evtx:event_id_4688", "evtx:event_id_1",
               "user_activity:userassist", "srum:application_resource_usage")
SOURCE_LABEL = {"evtx:event_id_1": "Sysmon 1", "evtx:event_id_4688": "Security 4688", "prefetch_run_event": "Prefetch",
                "bam": "BAM", "pca:app_launch": "PCA", "user_activity:userassist": "UserAssist",
                "srum:application_resource_usage": "SRUM", "shimcache": "Shimcache", "amcache:file": "Amcache"}
# whose spelling of a path is shown (the event logs and BAM keep Windows' own case; Amcache writes lower case)
_SPELLING = list(SOURCE_LABEL)
_KNOWN_FOLDER_PATHS = {
    "1AC14E77-02E7-4E5D-B744-2EB1AE5198B7": "C:\\Windows\\System32", "D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27": "C:\\Windows\\SysWOW64",
    "F38BF404-1D43-42F2-9305-67DE0B28FC23": "C:\\Windows", "905E63B6-C1BF-494E-B29C-65B732D3D21A": "C:\\Program Files",
    "6D809377-6AF0-444B-8957-A3773F02200E": "C:\\Program Files", "7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E": "C:\\Program Files (x86)",
}
_DEVICE = re.compile(r"^\\device\\harddiskvolume(\d+)\\", re.I)
_PROGRAM_FILES = re.compile(r"^c:\\program files( \(x86\))?\\([^\\]+)\\", re.I)
_USER_APP = re.compile(r"^c:\\users\\[^\\]+\\appdata\\local\\([^\\]+)\\", re.I)
_TWINS = (("\\system32\\", "\\syswow64\\"), ("\\framework\\", "\\framework64\\"))
_COMPONENT = re.compile(r"^(amd64|x86|wow64|arm64|msil)_microsoft-windows-.*_31bf3856ad364e35_", re.I)


def _sql() -> str:
    from theramin_core.core.saved_query_text import parse_saved_query
    return parse_saved_query(QUERY.read_text(encoding="utf-8"), "lolbas_binaries")["sql"]


def _iso(v):
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%dT%H:%M:%SZ")
    return v


def read_lolbas(con, fallback: str = "") -> dict:
    """{computer: [query rows]} from one DuckDB connection (records with no computer_name: fallback)."""
    cur = con.execute(_sql(), {"host": None, "start": None, "end": None})
    cols = [d[0] for d in cur.description]
    out: dict = {}
    for row in cur.fetchall():
        r = dict(zip(cols, row))
        out.setdefault(r.pop("host") or fallback, []).append(r)
    return out


def windows_volume(rows: list) -> str | None:
    """The HarddiskVolume number most of the rows' device paths reach \\Windows\\ through."""
    votes = Counter(m.group(1) for r in rows if (m := _DEVICE.match(r.get("path") or ""))
                    and (r["path"][m.end():].lower().startswith("windows\\")))
    return votes.most_common(1)[0][0] if votes else None


def c_path(path: str, volume: str | None) -> str:
    """The path as a C: path where it can be (see the module's docstring); as written otherwise."""
    p = re.sub(r"^(\\\\\?\\|\\\?\?\\)", "", (path or "").strip())
    m = re.match(r"^\\VOLUME\{[^}]*\}\\", p, re.I)
    if m:
        return "C:\\" + p[m.end():]
    m = _DEVICE.match(p)
    if m and volume is not None and m.group(1) == volume:
        return "C:\\" + p[m.end():]
    m = re.match(r"^\{([0-9A-Fa-f-]{36})\}\\", p)
    if m and m.group(1).upper() in _KNOWN_FOLDER_PATHS:
        return _KNOWN_FOLDER_PATHS[m.group(1).upper()] + "\\" + p[m.end():]
    return p


def usual(entry: dict, path: str):
    """Why a path the catalogue doesn't list is still a usual place for the program (see the module's docstring), or
    None."""
    listed = [p.lower() for p in entry.get("full_paths") or []]
    low = (path or "").lower()
    for a, b in _TWINS:
        for x, y in ((a, b), (b, a)):
            if x in low and lolbas_catalogue.expected(entry, low.replace(x, y, 1)):
                return "the 32/64-bit twin of a listed folder"
    if low.startswith("c:\\program files\\windowsapps\\"):
        return "a Store app's package folder"
    m = _PROGRAM_FILES.match(low)
    if m and any((x := _PROGRAM_FILES.match(p)) and x.group(2) == m.group(2) for p in listed):
        return "its install folder"
    m = _USER_APP.match(low)
    if m and any((x := re.match(r"^c:\\users\\<[^>]+>\\appdata\\local\\([^\\]+)\\", p)) and x.group(1) == m.group(1)
                 for p in listed):
        return "its per-user app folder"
    if any(p.startswith("c:\\windows\\") for p in listed) and low.startswith("c:\\windows\\") and (
            low.startswith("c:\\windows\\winsxs\\") or any(_COMPONENT.match(s) for s in low.split("\\"))):
        return "Windows' component store"
    return None


def _spelling(names: dict) -> str:
    """The path as the most trusted source wrote it: {source: spelling}."""
    for s in _SPELLING:
        if s in names:
            return names[s]
    return next(iter(names.values()))


def lolbas_section(rows: list, sid_names: dict | None = None) -> dict:
    """A host's page data from its query rows: one row per binary, and counts for the Overview and Start here."""
    sid_names = sid_names or {}
    catalogue = lolbas_catalogue.by_file()
    volume = windows_volume(rows)
    by_file: dict = {}
    for r in rows:
        b = by_file.setdefault(r["file_name"], {"paths": {}, "commands": {}, "users": set(), "sha1s": set(),
                                                  "docs": [], "more_commands": False})
        path = c_path(r["path"], volume)
        p = b["paths"].setdefault(path.lower(), {"names": {}, "sources": {}, "first": None, "last": None})
        p["names"].setdefault(r["source"], path)
        p["sources"][r["source"]] = p["sources"].get(r["source"], 0) + r["records"]
        first, last = _iso(r["first"]), _iso(r["last"])
        p["first"] = min(x for x in (p["first"], first) if x) if (p["first"] or first) else None
        p["last"] = max(x for x in (p["last"], last) if x) if (p["last"] or last) else None
        if r["source"] in RUN_SOURCES:
            b.setdefault("runs", []).append((first, last))
        if r.get("run_count") is not None and r["source"] == "prefetch_run_event":
            b["run_count"] = max(b.get("run_count") or 0, r["run_count"])
        if r["source"] == "shimcache" and r.get("executed"):
            b["shim_executed"] = True
        b["users"].update(sid_names.get(u, u) for u in r.get("users") or [])
        b["sha1s"].update(r.get("sha1s") or [])
        b["docs"].append((last or "", r.get("doc_ids") or []))
        if (r.get("distinct_command_lines") or 0) > COMMAND_LIMIT:
            b["more_commands"] = True
        for c in r.get("command_lines") or []:
            key = (c["command_line"], c.get("parent") or "")
            have = b["commands"].get(key)
            when = _iso(c.get("last"))
            if have:
                have["count"] += c["count"]
                have["last"] = max(x for x in (have["last"], when) if x) if (have["last"] or when) else None
            else:
                b["commands"][key] = {"command_line": c["command_line"][:COMMAND_CHARS], "parent": c.get("parent"),
                                      "count": c["count"], "last": when}
    out = []
    for name, b in by_file.items():
        entry = catalogue.get(name) or {"name": name}
        paths = []
        for p in b["paths"].values():
            shown = _spelling(p["names"])
            listed = lolbas_catalogue.expected(entry, shown)
            paths.append({"path": shown, "expected": listed, "usual": usual(entry, shown) if listed is False else None,
                          "sources": {SOURCE_LABEL.get(s, s): n for s, n in sorted(p["sources"].items(), key=lambda x: _SPELLING.index(x[0]) if x[0] in _SPELLING else 99)},
                          "ran": any(s in RUN_SOURCES for s in p["sources"]), "first": p["first"], "last": p["last"]})
        for p in paths:
            p["outside"] = p["expected"] is False and not p["usual"]
        paths.sort(key=lambda x: (not x["outside"], not x["ran"], x["path"].lower()))
        runs = b.get("runs") or []
        firsts = [f for f, _ in runs if f]
        lasts = [last for _, last in runs if last]
        commands = sorted(b["commands"].values(), key=lambda c: (c["last"] or "", c["command_line"], c["parent"] or ""), reverse=True)
        docs = [d for _, ids in sorted(b["docs"], key=lambda x: x[0], reverse=True) for d in ids]
        rec_ids = list(dict.fromkeys(docs))[:REC_LIMIT]
        unexpected = [p["path"] for p in paths if p["outside"]]
        out.append({
            "name": entry.get("name", name), "file": name, "kind": entry.get("kind"), "description": entry.get("description"),
            "categories": entry.get("categories", []), "mitre": entry.get("mitre", []), "privileges": entry.get("privileges", []),
            "use_cases": entry.get("use_cases", []), "url": entry.get("url"), "sigma": entry.get("sigma", []),
            "full_paths": entry.get("full_paths", []),
            "paths": paths, "unexpected": unexpected,
            "unexpected_ran": [p["path"] for p in paths if p["outside"] and p["ran"]],
            "ran": bool(runs), "first_run": min(firsts) if firsts else None, "last_run": max(lasts) if lasts else None,
            "run_count": b.get("run_count"), "shim_executed": bool(b.get("shim_executed")),
            "evidence": sorted({s for p in paths for s in p["sources"]}, key=lambda s: list(SOURCE_LABEL.values()).index(s)),
            "users": sorted(b["users"]), "sha1s": sorted(b["sha1s"]),
            "command_lines": commands[:COMMAND_LIMIT], "commands_total": len(commands),
            "more_commands": b["more_commands"] or len(commands) > COMMAND_LIMIT,
            **({"_rec": rec_ids} if rec_ids else {})})
    out.sort(key=lambda r: (not r["unexpected_ran"], not r["unexpected"], r["file"]))
    return {"rows": out, "summary": {
        "binaries": len(out), "ran": sum(1 for r in out if r["ran"]),
        "with_commands": sum(1 for r in out if r["command_lines"]),
        "unexpected_ran": [[r["name"], p, r["kind"]] for r in out for p in r["unexpected_ran"]],
        "unexpected": [[r["name"], p, r["kind"]] for r in out for p in r["unexpected"] if p not in r["unexpected_ran"]]}}


__all__ = ["COMMAND_LIMIT", "c_path", "lolbas_section", "read_lolbas", "usual", "windows_volume"]
