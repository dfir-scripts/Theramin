"""What the Linux parsers share: a UAC collection's layout, records, users by uid, times.

A UAC collection (https://github.com/tclahr/uac) is a folder holding uac.log (the collection's log: UAC's version,
the host name, operating system, time zone, mount point, the commands it ran), [root]/ (files copied from the system,
at their paths, their modified times kept), bodyfile/bodyfile.txt (every file's stat), live_response/ (command
output: processes, network, packages ...) and system/ (lists: SUID files, hidden files ...). The parsers take that
folder (--uac-root) and name each file by its path on the system ("/etc/passwd"), not its path in the collection.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

ROOT = "[root]"


def system_root(uac_root: Path) -> Path:
    return Path(uac_root) / ROOT


def system_path(uac_root: Path, path: Path) -> str:
    """A file's path on the system it was collected from: [root]/etc/passwd -> /etc/passwd."""
    try:
        return "/" + str(Path(path).relative_to(system_root(uac_root)))
    except ValueError:
        return str(path)


def iso(epoch) -> Optional[str]:
    """Seconds since 1970 as ISO UTC; None for 0 or nothing (a file system with no such time writes 0)."""
    try:
        n = float(epoch)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    try:
        return datetime.fromtimestamp(n, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def mtime(path: Path) -> Optional[str]:
    try:
        return iso(Path(path).stat().st_mtime)
    except OSError:
        return None


def record(source_tool: str, at: str, data: dict, computer_name: Optional[str], source_path: str,
           timestamp: Optional[str] = None, desc: Optional[str] = None, kind: str = "config",
           user: Optional[str] = None, ecs: Optional[dict] = None, summary: Optional[str] = None) -> dict:
    """theramin's record. ecs / summary go to data.ecs and data.summary, which normalize copies into the record's
    ECS fields and message."""
    data = dict(data)
    if ecs:
        data["ecs"] = {k: v for k, v in ecs.items() if v not in (None, "")}
    if summary:
        data["summary"] = summary
    return {"timestamp": timestamp, "timestamp_desc": desc if timestamp else None, "kind": kind,
            "artifact_type": at, "computer_name": computer_name, "user": user, "source_tool": source_tool,
            "source_path": source_path, "data": data}


# Bytes that aren't UTF-8 (a file name in Latin-1, a binary blob in a history file) are kept as \xNN text: seen,
# searchable, and valid in JSON
ERRORS = "backslashreplace"


def read_text(path: Path, limit: int = 64 * 2**20) -> str:
    with open(path, "rb") as f:
        raw = f.read(limit)
    return raw.decode("utf-8", errors=ERRORS)


def users(uac_root: Path) -> dict[int, str]:
    """uid -> user name, from /etc/passwd."""
    out = {}
    p = system_root(uac_root) / "etc" / "passwd"
    if p.is_file():
        for line in read_text(p).splitlines():
            f = line.split(":")
            if len(f) >= 7 and f[2].isdigit():
                out.setdefault(int(f[2]), f[0])
    return out


def homes(uac_root: Path) -> list[tuple[Optional[str], Path]]:
    """(user, home folder in the collection) for each home folder collected: /root, /home/*, and passwd's homes."""
    root = system_root(uac_root)
    seen, out = set(), []
    by_home = {}
    p = root / "etc" / "passwd"
    if p.is_file():
        for line in read_text(p).splitlines():
            f = line.split(":")
            if len(f) >= 7 and f[5].startswith("/"):
                by_home.setdefault(f[5].rstrip("/") or "/", f[0])
    cands = [root / "root"] + sorted((root / "home").glob("*")) + [root / h.lstrip("/") for h in by_home if h != "/"]
    for d in cands:
        if d.is_dir() and d.resolve() not in seen:
            seen.add(d.resolve())
            sp = system_path(uac_root, d)
            out.append((by_home.get(sp) or (d.name if sp.startswith("/home/") else "root" if sp == "/root" else None), d))
    # / itself: a shell with HOME unset or / (sudo without -i, a service account, a shell from an exploit) writes
    # /.bash_history; which user wrote it isn't recorded (several accounts have / as home), so None
    if any((root / n).is_file() for n in (".bash_history", ".sh_history", ".zsh_history", ".ash_history")) \
            and root.resolve() not in seen:
        out.append((None, root))
    return out


def uac_info(uac_root: Path) -> dict:
    """uac.log's header lines ("INF Hostname: sg", "INF Time zone: Asia/Dubai", ...) as a dict, with the collection's
    first and last times (its lines' own "2026-11-26 22:56:55 +0400")."""
    p = Path(uac_root) / "uac.log"
    info: dict = {}
    if not p.is_file():
        return info
    first = last = None
    rx = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4}) (\w{3}) (.*)$")
    with open(p, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = rx.match(line.rstrip("\n"))
            if not m:
                continue
            first = first or m[1]
            last = m[1]
            if m[2] == "INF" and ": " in m[3] and len(info) < 60:
                k, v = m[3].split(": ", 1)
                if re.fullmatch(r"[A-Za-z][A-Za-z /()-]{1,40}", k):
                    info.setdefault(k.strip(), v.strip())
            elif m[2] == "INF" and m[3].startswith("Unix-like Artifacts Collector"):
                info.setdefault("UAC version", m[3].rsplit(" ", 1)[-1])
    for k, v in (("started", first), ("finished", last)):
        if v:
            info[k] = datetime.strptime(v, "%Y-%m-%d %H:%M:%S %z").astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return info


def mount_point(uac_root: Path, info: Optional[dict] = None) -> str:
    """The folder UAC collected from (uac.log's "Mount point"): "/" for a live system, the image's mount for an
    offline collection (uac -p offline --mount-point). Files under [root]/ are at their system paths either way, but
    the bodyfile, hash_executables and system/ lists keep the mount point in front of every path."""
    mp = (info if info is not None else uac_info(uac_root)).get("Mount point") or "/"
    return mp.rstrip("/") or "/"


def is_offline(mp: str) -> bool:
    return mp != "/"


def on_system(path: str, mp: str) -> str:
    """A path as UAC listed it -> its path on the system: <mount point>/etc/passwd -> /etc/passwd."""
    if mp == "/":
        return path
    if path == mp:
        return "/"
    if path.startswith(mp + "/"):
        return path[len(mp):]
    return path


def write(records, output: Optional[Path], name: str, what: str = "records") -> int:
    """Write the records as JSONL and say how many (theramin's step line: "th_x.py: N records -> FILE")."""
    n = 0
    out = open(output, "w", encoding="utf-8") if output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
            n += 1
    finally:
        if output:
            out.close()
    where = output or "stdout"
    print(f"{name}: {n} {what} -> {where}" if n else f"{name}: nothing found -> {where}", file=sys.stderr)
    return n


def iter_lines(path: Path) -> Iterator[str]:
    with open(path, encoding="utf-8", errors=ERRORS) as f:
        for line in f:
            yield line.rstrip("\n")
