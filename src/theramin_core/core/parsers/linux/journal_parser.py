#!/usr/bin/env python3
"""
th_journal_parser.py: a Linux system's systemd journal (/var/log/journal, /run/log/journal in a UAC collection),
read by the processing machine's own journalctl (systemd's reader: zstd, lz4 and xz entries, damaged and rotated
files), for the times the system's text logs don't cover.

rsyslog writes nearly every journal entry to the text logs too (syslog or messages, auth.log or secure, kern.log...),
which the Logs step (th_log_load.py --host) already loads; loading both would hold each event twice. So an entry is
written only when its time is outside every span (first to last time) of the text logs that would hold it: auth and
authpriv entries against auth.log/secure, cron's against cron and syslog, mail's against mail.log/maillog and
syslog, the kernel's against kern.log and syslog/messages, auditd's (transport audit) against audit.log, any other
against syslog/messages (and daemon.log, user.log). The spans are read from the Logs step's records in the host's
Logs/ folder (--logs), so their times are converted exactly as those records' were. A system with no rsyslog
(Fedora, Debian 12, Arch) has no such logs: every entry is written. --all writes every entry whatever the text logs
hold. Checked on a real Ubuntu 24.04 collection (152,456 entries; syslog and auth.log 150,603 lines over the same
four weeks): 139,853 text lines are a journal entry written as below, to the second and byte for byte; the others are
the same entries as rsyslog rewrites them (control characters as #011, "message repeated N times") and a few the
journal alone holds (kernel lines rsyslog never got), which are left out with the rest of their span. What the
journal added there: 853 entries of the first boot before rsyslog started.

Records: journal:entry, in the shape of the Logs step's syslog records (syslog.host, syslog.app, syslog.pid,
syslog.message; the summary "[host] app: message" that the Linux pages' SSH and sudo lists read), with the journal's
own fields under journal.* (unit, program, command line, uid, boot, transport, priority, facility) and the user's
name from /etc/passwd under data.ecs. The time is the journal's own (__REALTIME_TIMESTAMP, UTC, microseconds).

At most --max-records entries are written (5 million by default, th_log_load.py's cap for a source): the newest,
as journalctl gives them newest first (a system with no rsyslog writes every entry to the journal alone). The step
says when it stopped and how far back it got.

journalctl from systemd 252 or newer reads the "compact" journals systemd 252+ writes (Ubuntu 24.04 has 255,
22.04's 249 can't): a file it can't read is named on the step's line.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from bisect import bisect_right
import heapq
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from theramin_core.core import zjsonl
from theramin_core.core.parsers.linux.common import record, system_root, users, write
from theramin_core.core.parsers.netlogs.log_load import MAX_RECORDS

SOURCE_TOOL = "journal_parser.py"
OUTPUT_DIR = "systemd-journal"          # below the host's Logs/: never a profile's name (the journal isn't text)
JOURNAL_DIRS = ("var/log/journal", "run/log/journal")
KEEP = {"_SYSTEMD_UNIT": "journal.unit", "_SYSTEMD_USER_UNIT": "journal.user_unit", "_EXE": "journal.exe",
        "_CMDLINE": "journal.cmdline", "_COMM": "journal.comm", "_UID": "journal.uid", "_GID": "journal.gid",
        "_BOOT_ID": "journal.boot_id", "_TRANSPORT": "journal.transport", "PRIORITY": "journal.priority",
        "SYSLOG_FACILITY": "journal.facility", "_PID": "journal.pid", "_AUDIT_LOGINUID": "journal.audit_loginuid",
        "_AUDIT_SESSION": "journal.audit_session", "UNIT": "journal.about_unit", "USER_UNIT": "journal.about_user_unit"}
# the text logs, by file name (rotations too: auth.log.1, secure-20261122, syslog.2.gz), that hold each kind of entry
FAMILIES = {
    "auth": re.compile(r"^(auth\.log|secure)\b"),
    "cron": re.compile(r"^cron\b"),
    "mail": re.compile(r"^(mail\.log|maillog|mail\.(info|warn|err))\b"),
    "kern": re.compile(r"^kern\.log\b"),
    "daemon": re.compile(r"^(daemon\.log|user\.log)\b"),
    "audit": re.compile(r"^audit\.log\b"),
    "all": re.compile(r"^(syslog|messages)\b"),
}
AUTH, MAIL, CRON, KERN = ("4", "10"), "2", "9", "0"
# rsyslog stamps a line when it receives it, a few milliseconds after the journal did: the entry a rotated file starts
# with is just before that file's first time. Near a span's edge an entry counts as covered only when the same line
# (its summary) is among the file's first or last lines.
EDGE_SECONDS = 5
EDGE_LINES = 500


def family(entry: dict) -> tuple[str, ...]:
    """The text logs that would hold this entry (FAMILIES' names)."""
    if entry.get("_TRANSPORT") == "audit":
        return ("audit",)
    fac = str(entry.get("SYSLOG_FACILITY") or "")
    if fac in AUTH:
        return ("auth",)
    if fac == CRON:
        return ("cron", "all")
    if fac == MAIL:
        return ("mail", "all")
    if entry.get("_TRANSPORT") == "kernel" or fac == KERN:
        return ("kern", "all")
    return ("all", "daemon")


class Coverage:
    """Each family's spans (first, last time of each text log file), merged; covered() says whether an entry is in
    one, or near one's edge with its line among those the edge's file holds (edges: {family: {summary}})."""

    def __init__(self, spans: dict[str, list[tuple[str, str]]], edges: Optional[dict[str, set]] = None):
        self.edges = edges or {}
        self.spans: dict[str, list[tuple[str, str]]] = {}
        for fam, items in spans.items():
            merged: list[list[str]] = []
            for a, b in sorted(items):
                if merged and a <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], b)
                else:
                    merged.append([a, b])
            self.spans[fam] = [(a, b) for a, b in merged]
        self._starts = {f: [a for a, _ in s] for f, s in self.spans.items()}

    def __bool__(self) -> bool:
        return any(self.spans.values())

    def covered(self, when: str, families: tuple[str, ...], summary: Optional[str] = None) -> bool:
        for f in families:
            starts = self._starts.get(f, [])
            i = bisect_right(starts, when) - 1
            if i >= 0 and when <= self.spans[f][i][1]:
                return True
            if summary is not None and summary in self.edges.get(f, ()):
                t = _secs(when)
                near = [self.spans[f][j] for j in (i, i + 1) if 0 <= j < len(starts)]
                if any(abs(t - _secs(a)) <= EDGE_SECONDS or abs(t - _secs(b)) <= EDGE_SECONDS for a, b in near):
                    return True
        return False


def _secs(ts: str) -> float:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


def _norm(ts: str) -> str:
    """An ISO UTC time with microseconds, so times compare as text."""
    t = ts.rstrip("Z")
    if "." not in t:
        t += ".000000"
    whole, frac = t.split(".", 1)
    return f"{whole}.{(frac + '000000')[:6]}Z"


def coverage(logs: Optional[Path]) -> tuple[Coverage, dict]:
    """The text logs' spans from the Logs step's records below logs (this parser's own output left out), and
    {file: (family, first, last)} for the step's line."""
    found: dict[str, list] = {}
    # each file's earliest and latest lines by time, (time, summary): the Logs step splits a file's lines among its
    # sources' folders, so the order they are read in isn't the file's
    heads: dict[str, list] = {}     # a max-heap of the earliest: (negated seconds, time, summary)
    tails: dict[str, list] = {}     # a min-heap of the latest
    if logs and logs.is_dir():
        for folder in sorted(p for p in logs.iterdir() if p.is_dir() and p.name != OUTPUT_DIR):
            for path in zjsonl.jsonl_files(folder):
                with zjsonl.open_text(path) as fh:
                    for line in fh:
                        try:
                            rec = json.loads(line)
                        except ValueError:
                            continue
                        src, ts = rec.get("source_path"), rec.get("timestamp")
                        if not src or not ts:
                            continue
                        name = Path(src).name
                        fam = next((f for f, rx in FAMILIES.items() if rx.match(name)), None)
                        if fam is None:
                            continue
                        ts = _norm(ts)
                        summ, secs = (rec.get("data") or {}).get("summary"), _secs(ts)
                        _keep(heads.setdefault(src, []), (-secs, ts, summ))
                        _keep(tails.setdefault(src, []), (secs, ts, summ))
                        cur = found.get(src)
                        if cur is None:
                            found[src] = [fam, ts, ts]
                        else:
                            cur[1], cur[2] = min(cur[1], ts), max(cur[2], ts)
    spans: dict[str, list] = {}
    edges: dict[str, set] = {}
    for src, (fam, a, b) in found.items():
        spans.setdefault(fam, []).append((a, b))
        lo, hi = _secs(a), _secs(b)
        for _, ts, summ in heads.get(src, []) + tails.get(src, []):
            if summ and (_secs(ts) - lo <= EDGE_SECONDS or hi - _secs(ts) <= EDGE_SECONDS):
                edges.setdefault(fam, set()).add(summ)
    return Coverage(spans, edges), {k: tuple(v) for k, v in found.items()}


def _keep(heap: list, item: tuple) -> None:
    """Keep the EDGE_LINES largest items (by their first value) in a min-heap."""
    if len(heap) < EDGE_LINES:
        heapq.heappush(heap, item)
    elif item[0] > heap[0][0]:
        heapq.heapreplace(heap, item)


def journal_dirs(uac_root: Path) -> list[Path]:
    """Every folder of the collection holding journal files (one per machine id, and the files of a journal folder
    itself), in order."""
    root = system_root(uac_root)
    out = []
    for rel in JOURNAL_DIRS:
        base = root / rel
        if not base.is_dir():
            continue
        for d in [base] + sorted(p for p in base.rglob("*") if p.is_dir()):
            if any(f.is_file() and (f.name.endswith(".journal") or f.name.endswith(".journal~")) for f in d.iterdir()):
                out.append(d)
    return out


def _text(v) -> Optional[str]:
    """A journal field's value as journalctl's JSON gives it: text, bytes as a list of numbers, a repeated field as a
    list of those (the first is kept)."""
    if v is None:
        return None
    if isinstance(v, list):
        if v and all(isinstance(x, int) for x in v):
            return bytes(v).decode("utf-8", errors="backslashreplace")
        return _text(v[0]) if v else None
    return str(v)


def journalctl_version() -> Optional[int]:
    exe = shutil.which("journalctl")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"systemd (\d+)", out)
    return int(m[1]) if m else None


def journal_files(dirs: list[Path]) -> list[Path]:
    return [f for d in dirs for f in sorted(d.iterdir())
            if f.is_file() and (f.name.endswith(".journal") or f.name.endswith(".journal~"))]


def read_entries(files: list[Path], problems: list) -> Iterator[dict]:
    """Every file's entries in one journalctl, newest first (journalctl merges them by time, as --directory does: the
    same entries on the collection checked), so a cap keeps the newest across /var/log and /run/log. Stopping early
    (the caller closes the generator) ends journalctl."""
    cmd = ["journalctl", "--output", "json", "--all", "--no-pager", "--quiet", "--reverse"]
    for f in files:
        cmd += ["--file", str(f)]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                            errors="backslashreplace")
    assert proc.stdout is not None and proc.stderr is not None
    done = False
    try:
        for line in proc.stdout:
            try:
                yield json.loads(line)
            except ValueError:
                problems.append("a line journalctl wrote isn't JSON")
        done = True
    finally:
        if not done:
            proc.kill()
        err = proc.stderr.read()
        rc = proc.wait()
        for e in err.splitlines():
            if e.strip():
                problems.append(e.strip())
        if done and rc not in (0, 1):   # 1: no entries
            problems.append(f"journalctl ended with {rc}")


def entry_record(e: dict, comp: Optional[str], source: str, names: dict[int, str]) -> Optional[dict]:
    us = _text(e.get("__REALTIME_TIMESTAMP"))
    if not us or not us.isdigit():
        return None
    when = datetime.fromtimestamp(int(us) / 1e6, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    transport = _text(e.get("_TRANSPORT"))
    app = _text(e.get("SYSLOG_IDENTIFIER")) or _text(e.get("_COMM")) or ("kernel" if transport == "kernel" else None)
    # as rsyslog writes it: a syslog() sender's own pid only (sudo logs none), journald's for the others
    pid = _text(e.get("SYSLOG_PID")) if transport in ("syslog", "kernel") else (_text(e.get("SYSLOG_PID")) or _text(e.get("_PID")))
    msg = _text(e.get("MESSAGE")) or ""
    host = _text(e.get("_HOSTNAME"))
    data = {"syslog.host": host, "syslog.app": app, "syslog.pid": pid, "syslog.message": msg}
    for k, name in KEEP.items():
        v = _text(e.get(k))
        if v not in (None, ""):
            data[name] = v
    uid = data.get("journal.uid")
    user = names.get(int(uid)) if uid and uid.isdigit() else None
    summary = (f"[{host}] " if host else "") + (f"{app}: " if app else "") + msg[:500]
    return record(SOURCE_TOOL, "journal:entry", data, comp, source, when, "Logged", "event", user=user,
                  ecs={"user.name": user, "user.id": uid}, summary=summary)


def run(uac_root: Path, comp: Optional[str], logs: Optional[Path], everything: bool, stats: dict,
        max_records: int = MAX_RECORDS) -> Iterator[dict]:
    """The records, newest first; at max_records the rest (older) aren't read (stats: capped, oldest)."""
    cov, files = (Coverage({}), {}) if everything else coverage(logs)
    dirs = journal_dirs(uac_root)
    stats.update({"text_logs": files, "covered": 0, "entries": 0, "problems": [], "dirs": [str(d) for d in dirs],
                  "written": 0, "capped": False, "oldest": None})
    names = users(uac_root)
    root = system_root(uac_root)
    # each entry's folder by its machine id (the folder's name); the journal folder itself otherwise
    by_machine = {d.name: "/" + d.relative_to(root).as_posix() for d in dirs}
    fallback = "/" + dirs[0].relative_to(root).as_posix() if dirs else ""
    entries = read_entries(journal_files(dirs), stats["problems"])
    try:
        for e in entries:
            stats["entries"] += 1
            rec = entry_record(e, comp, by_machine.get(_text(e.get("_MACHINE_ID")) or "", fallback), names)
            if rec is None:
                continue
            if cov and cov.covered(rec["timestamp"], family(e), rec["data"]["summary"]):
                stats["covered"] += 1
                continue
            if stats["written"] >= max_records:
                stats["capped"] = True
                break
            stats["written"] += 1
            stats["oldest"] = rec["timestamp"]
            yield rec
    finally:
        entries.close()


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="A UAC collection's systemd journal, for the times its text logs don't cover.")
    ap.add_argument("--uac-root", type=Path, required=True, help="the collection's folder (holding [root])")
    ap.add_argument("--comp-name")
    ap.add_argument("--logs", type=Path, help="the host's Logs/ folder (the Logs step's records): the text logs' spans")
    ap.add_argument("--all", action="store_true", help="every entry, whatever the text logs hold")
    ap.add_argument("--max-records", type=int, default=MAX_RECORDS,
                    help=f"keep at most this many, the newest (default {MAX_RECORDS:,}, as th_log_load.py's per source)")
    ap.add_argument("-o", "--output", type=Path)
    args = ap.parse_args(argv)
    name = "th_journal_parser.py"
    if not journal_dirs(args.uac_root):
        print(f"{name}: nothing found (no journal files in the collection)", file=sys.stderr)
        return 0
    version = journalctl_version()
    if version is None:
        print(f"{name}: journalctl isn't installed (systemd's): the journal wasn't read", file=sys.stderr)
        return 1
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
    stats: dict = {}
    write(run(args.uac_root, args.comp_name, args.logs, args.all, stats, args.max_records), args.output, name)
    if stats["capped"]:
        print(f"warning: the journal has more than {args.max_records:,} entries to load: the newest kept, back to "
              f"{stats['oldest']}; older ones weren't read (--max-records)", file=sys.stderr)
    if stats["text_logs"]:
        print(f"{name}: {stats['entries']:,} entries, {stats['covered']:,} left out (in the text logs' spans: "
              f"{len(stats['text_logs'])} file(s))", file=sys.stderr)
    elif not args.all:
        print(f"{name}: {stats['entries']:,} entries read, no text logs to compare with" +
              ("" if stats["capped"] else ": every entry written"), file=sys.stderr)
    unread = [p for p in stats["problems"] if re.search(r"unsupported|not supported|protocol", p, re.I)]
    for p in stats["problems"][:10]:
        print(f"warning: {p}", file=sys.stderr)
    if unread and version < 252:
        print(f"warning: journalctl is systemd {version}'s: journals written by systemd 252 or newer need a newer one",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
