"""Signs of covering tracks on a Linux host: what is missing or was changed, not the commands that did it (the Sigma
page's indicator-removal rules, shown here too, catch those).

- History: a shell's history file that is a link (to /dev/null: nothing is ever kept), empty, or not written since
  several of its user's logons (each with a terminal: wtmp, sshd, auditd), and a live process whose environment sends
  history nowhere (HISTFILE=/dev/null or empty). "Not written since" counts only a shell's history in its user's home
  (passwd's): root's is /root/.bash_history, not /.bash_history (a shell started with no home), and a program's
  history (.mysql_history) is written only when the program runs.
- Logons missing from wtmp: a logon with a terminal (tty, pts) that auditd recorded (USER_LOGIN success) with no wtmp
  login within LOGON_SECONDS (the same user, or any when auditd's uid no longer has an account: a deleted one), and a
  user whose lastlog login is later than any of theirs in wtmp, while wtmp reaches back that far; wtmp empty or missing.
  A logon with no terminal (scp, a command over ssh: auditd's terminal "ssh") never writes wtmp and isn't counted.
- Logs: a system log (syslog/messages, auth.log/secure, audit.log, kern.log, wtmp) that is empty, or missing while
  its rotated copies are there; a log whose last line is later than the file's modified time (the time set back: a
  whole number of hours may be the log's time zone, so said apart); a kind of log ending LATE_HOURS or more before the
  latest line of the others (or a live collection's start); a silence of GAP_HOURS or more in one that doesn't end with
  a boot (wtmp's boots, auditd's SYSTEM_BOOT, the kernel's "Linux version" line: one after the silence began, with the
  log writing again within RESUME_MINUTES of it; a boot followed by more silence doesn't explain it).

Checked on a real CentOS 7 server where none of this happened: no row, and its two silences in audit.log (a
three-day shutdown, an unclean stop) each end with a boot.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Optional

LOGON_SECONDS = 120
LATE_HOURS = 24
GAP_HOURS = 6
BACKDATED_MINUTES = 10
RESUME_MINUTES = 30
NOT_WRITTEN_LOGONS = 3
HISTORY = r"/\.(bash|zsh|sh|ash|ksh|mksh|mysql|psql|python|sqlite|node_repl|rediscli)_history$|/\.(history|zhistory)$|/\.local/share/fish/fish_history$"
# the system's own logs: their current file, and the kind each rotation belongs to
CURRENT = {"wtmp": "/var/log/wtmp", "syslog": ("/var/log/syslog", "/var/log/messages"),
           "auth": ("/var/log/auth.log", "/var/log/secure"), "audit": "/var/log/audit/audit.log", "kern": "/var/log/kern.log"}
FAMILIES = {"syslog": r"^/var/log/(syslog|messages)([.-][0-9]+)*(\.gz)?$", "auth": r"^/var/log/(auth\.log|secure)([.-][0-9]+)*(\.gz)?$",
            "audit": r"^/var/log/audit/audit\.log(\.[0-9]+)?$", "kern": r"^/var/log/kern\.log(\.[0-9]+)*(\.gz)?$",
            "cron": r"^/var/log/cron([.-][0-9]+)*(\.gz)?$"}
_TERMINAL = re.compile(r"^(/dev/)?(tty|pts)")
# a shell's own history (a logon's shell writes it), as against a program's (mysql, python: written only when it runs)
SHELL_HISTORY = re.compile(r"/\.(bash|zsh|sh|ash|ksh|mksh)_history$|/\.(history|zhistory)$|/fish_history$")


def _s(field: str) -> str:
    return f"json_extract_string(data['{field}'], '$')"


def _iso(d) -> Optional[str]:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(d, datetime) else d


def _dt(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def _system_path(src: Optional[str]) -> Optional[str]:
    """A log record's source file as the system knew it: <collection>/[root]/var/log/x -> /var/log/x."""
    if not src:
        return None
    return "/" + src.split("[root]/", 1)[1] if "[root]/" in src else src


def _owner(path: str, owner: Optional[str]) -> Optional[str]:
    m = re.match(r"^/home/([^/]+)/", path)
    return owner or (m[1] if m else "root" if path.startswith("/root/") else None)


# ---------------------------------------------------------------------------

def _logons(con, comp: str, h: dict, names: dict) -> list[dict]:
    """Every logon with a terminal: wtmp's, auditd's (USER_LOGIN success, a tty or pts) and sshd's with a pty."""
    out = []
    for user, ts, line, doc in con.execute(
            f"select coalesce(\"user\", {_s('user')}), timestamp_utc, {_s('line')}, doc_id from records "
            "where computer_name = ? and artifact_type = 'utmp:login'", [comp]).fetchall():
        out.append({"source": "wtmp", "user": user, "time": ts, "terminal": line, "_doc": doc})
    for acct, uid, auid, ts, term, doc in con.execute(
            f"select {_s('acct')}, {_s('id')}, {_s('auid')}, timestamp_utc, {_s('terminal')}, doc_id from records "
            f"where computer_name = '{comp.replace(chr(39), chr(39) * 2)}' and parser = 'netlog' and "
            f"map_contains(data, 'audit_serial') and {_s('type')} = 'USER_LOGIN' and {_s('res')} in ('success', '1')").fetchall():
        if not _TERMINAL.match(term or ""):
            continue
        user = acct if acct not in (None, "?", "(unknown)") else names.get(str(uid)) or names.get(str(auid))
        out.append({"source": "auditd", "user": user, "time": ts, "terminal": term, "_doc": doc})
    return out


def history_files(con, comp: str, h: dict, logons: list) -> list[dict]:
    homes = {a.get("user"): (a.get("home") or "").rstrip("/") for a in h.get("accounts") or [] if a.get("user")}
    rows = con.execute(f"select {_s('path')}, {_s('mode')}, try_cast({_s('size')} as bigint), {_s('link_target')}, "
                       f"{_s('modified')}, {_s('changed')}, {_s('owner')}, doc_id from records where computer_name = ? and "
                       f"artifact_type = 'linux:file' and regexp_matches({_s('path')}, ?) order by 1", [comp, HISTORY]).fetchall()
    out = []
    for path, mode, size, link, modified, changed, owner, doc in rows:
        user = _owner(path, owner)
        notes, level = [], None
        if (mode or "").startswith("l") or link:
            notes.append(f"a link to {link or '?'}")
            level = "bad" if (link or "").rstrip("/") in ("/dev/null", "/dev/zero") else "warn"
        elif size == 0:
            notes.append("empty")
            level = "warn"
        written = _dt(modified)
        mine = [x for x in logons if x["user"] == user and x["source"] in ("wtmp", "auditd")]
        after = sorted({_iso(x["time"]) for x in mine if written and x["time"] > written + timedelta(days=1)})
        # only a shell's history in its user's home: root's is /root's, not /.bash_history (a shell with no home)
        own = bool(SHELL_HISTORY.search(path)) and user in homes and homes[user] and path.startswith(homes[user] + "/")
        if not own:
            after = []
        if not level and len(after) >= NOT_WRITTEN_LOGONS:
            notes.append(f"not written since {len(after)} logons of {user}, the last {after[-1]}")
            level = "warn"
        out.append({"path": path, "user": user, "mode": mode, "size": size, "link": link, "modified": modified, "changed": changed,
                    "logons_after": len(after), "last_logon": after[-1] if after else None, "notes": notes, "level": level, "_doc": doc})
    out.sort(key=lambda r: ({"bad": 0, "warn": 1}.get(r["level"], 2), r["path"]))
    return out


def history_environment(h: dict) -> list[dict]:
    out = []
    for p in h.get("processes") or []:
        env = p.get("environment") or {}
        if "HISTFILE" in env and (env["HISTFILE"] or "").strip() in ("", "/dev/null", "/dev/zero"):
            out.append({"pid": p.get("pid"), "user": p.get("user"), "command": p.get("command") or p.get("exe"),
                        "histfile": env["HISTFILE"], "started": p.get("started"), "level": "bad", "_doc": p.get("_doc")})
    return out


def missing_logons(con, comp: str, logons: list, files: dict) -> dict:
    wt = [x for x in logons if x["source"] == "wtmp"]
    first = min((x["time"] for x in wt), default=None)
    out: dict = {"auditd": [], "lastlog": [], "wtmp_file": None, "wtmp_from": _iso(first)}
    for x in logons:
        if x["source"] != "auditd" or first is None or x["time"] < first:
            continue
        near = [w for w in wt if (x["user"] is None or w["user"] == x["user"])
                and abs((w["time"] - x["time"]).total_seconds()) <= LOGON_SECONDS]
        if not near:
            out["auditd"].append({"time": _iso(x["time"]), "user": x["user"], "terminal": x["terminal"], "level": "bad", "_doc": x["_doc"]})
    for user, ts, doc in con.execute(f"select coalesce(\"user\", {_s('user')}), timestamp_utc, doc_id from records "
                                     "where computer_name = ? and artifact_type = 'lastlog:last_login'", [comp]).fetchall():
        if not user or first is None or ts < first:
            continue
        latest = max((w["time"] for w in wt if w["user"] == user), default=None)
        if latest is None or (ts - latest).total_seconds() > LOGON_SECONDS:
            out["lastlog"].append({"user": user, "lastlog": _iso(ts), "wtmp_latest": _iso(latest), "level": "bad", "_doc": doc})
    wfile = files.get(CURRENT["wtmp"])
    if any(x["source"] == "auditd" for x in logons) or out["lastlog"]:
        if wfile is None:
            out["wtmp_file"] = {"path": CURRENT["wtmp"], "problem": "missing", "level": "bad"}
        elif wfile["size"] == 0:
            out["wtmp_file"] = {**wfile, "problem": "empty", "level": "bad"}
    return out


def _files(con, comp: str) -> dict:
    return {p: {"path": p, "size": size, "modified": m, "changed": c, "_doc": doc} for p, size, m, c, doc in con.execute(
        f"select {_s('path')}, try_cast({_s('size')} as bigint), {_s('modified')}, {_s('changed')}, doc_id from records "
        f"where computer_name = ? and artifact_type = 'linux:file' and starts_with({_s('path')}, '/var/log/')", [comp]).fetchall()}


def log_problems(con, comp: str, h: dict, files: dict) -> dict:
    out: dict = {"empty": [], "backdated": [], "spans": [], "ended_early": [], "silent": []}
    # empty, or missing beside its rotations
    for kind, paths in CURRENT.items():
        for p in ([paths] if isinstance(paths, str) else paths):
            f = files.get(p)
            rotated = [q for q in files if q != p and re.match(re.escape(p) + r"([.-][0-9]+)+(\.gz)?$", q)]
            if f and f["size"] == 0:
                out["empty"].append({**f, "kind": kind, "problem": "empty", "level": "bad"})
            elif f is None and rotated:
                out["empty"].append({"path": p, "kind": kind, "problem": f"missing, while {len(rotated)} rotated copies are there",
                                     "level": "bad"})
    # each log file's last line against its modified time
    for src, last in con.execute("select source_path, max(timestamp_utc) from records where computer_name = ? and "
                                 "parser = 'netlog' and timestamp_utc is not null group by 1", [comp]).fetchall():
        p = _system_path(src)
        f = files.get(p)
        mod = _dt(f["modified"]) if f else None
        if not mod or not last:
            continue
        ahead = (last - mod).total_seconds()
        if ahead > BACKDATED_MINUTES * 60:
            hours = ahead / 3600
            zone = abs(hours - round(hours)) * 60 <= 1 and round(hours) <= 14
            out["backdated"].append({"path": p, "last_line": _iso(last), "modified": f["modified"], "changed": f["changed"],
                                     "ahead_minutes": round(ahead / 60), "maybe_time_zone": zone,
                                     "level": "warn" if zone else "bad", "_doc": f["_doc"]})
    # each kind's span, and how far its end is from the latest line of any
    fam_sql = " ".join(f"when regexp_matches(p, '{rx}') then '{k}'" for k, rx in FAMILIES.items())
    host = comp.replace("'", "''")
    con.execute(f"create or replace temp table th_logkinds as select * from (select case {fam_sql} end kind, ts from "
                f"(select regexp_replace(source_path, '^.*\\[root\\]', '') p, timestamp_utc ts from records where "
                f"computer_name = '{host}' and parser = 'netlog' and timestamp_utc is not null)) where kind is not null")
    try:
        spans = con.execute("select kind, count(*), min(ts), max(ts) from th_logkinds group by 1 order by 1").fetchall()
        boots = [r[0] for r in con.execute(
            f"select timestamp_utc from records where computer_name = '{host}' and timestamp_utc is not null and ("
            f"artifact_type = 'utmp:boot' or (map_contains(data, 'audit_serial') and {_s('type')} = 'SYSTEM_BOOT') or "
            f"(parser in ('netlog', 'journal') and {_s('syslog.app')} = 'kernel' and contains(message, 'kernel: Linux version ')))"
        ).fetchall()]
        gaps = con.execute(f"select kind, prev, ts from (select kind, ts, lag(ts) over (partition by kind order by ts) prev "
                           f"from th_logkinds) where ts - prev >= interval {GAP_HOURS} hour order by kind, prev").fetchall()
    finally:
        con.execute("drop table if exists th_logkinds")
    coll = h.get("collection") or {}
    live = None if coll.get("offline") else _dt(coll.get("started"))
    latest = max([s[3] for s in spans] + ([live] if live else []), default=None)
    for kind, n, first, last in spans:
        behind = round((latest - last).total_seconds() / 3600, 1) if latest else None
        row = {"kind": kind, "lines": n, "first": _iso(first), "last": _iso(last), "hours_before_latest": behind}
        out["spans"].append(row)
        if behind is not None and behind >= LATE_HOURS:
            out["ended_early"].append({**row, "latest": _iso(latest), "level": "warn"})
    explained = 0
    for kind, prev, ts in gaps:
        # a boot after the silence began, with logging back within RESUME_MINUTES of it: the system was off
        boot = next((b for b in boots if prev < b <= ts + timedelta(minutes=10) and ts - b <= timedelta(minutes=RESUME_MINUTES)), None)
        if boot:
            explained += 1
            continue
        out["silent"].append({"kind": kind, "from": _iso(prev), "to": _iso(ts),
                              "hours": round((ts - prev).total_seconds() / 3600, 1), "level": "warn"})
    out["silences_with_a_boot"] = explained
    out["latest"] = _iso(latest)
    return out


def indicator_removal(h: dict) -> list[dict]:
    """The Sigma page's hits of rules tagged ATT&CK T1070 (Indicator Removal)."""
    s = h.get("sigma") or {}
    rules = s.get("rules") or {}
    return [{**x, "title": rules[x["rule"]]["title"], "level": rules[x["rule"]]["level"], "url": rules[x["rule"]].get("url")}
            for x in s.get("hits") or [] if any(str(t).startswith("attack.t1070") for t in rules.get(x["rule"], {}).get("tags") or [])]


def read_tracks(con, comp: str, h: dict) -> dict:
    names = {str(a.get("uid")): a.get("user") for a in h.get("accounts") or [] if a.get("uid") is not None}
    logons = _logons(con, comp, h, names)
    files = _files(con, comp)
    out = {"history": history_files(con, comp, h, logons), "history_env": history_environment(h),
           "logons": missing_logons(con, comp, logons, files), "logs": log_problems(con, comp, h, files),
           "sigma": indicator_removal(h)}
    lv = lambda rows: [r for r in rows if r.get("level") in ("bad", "warn")]
    out["summary"] = {
        "bad": len([r for r in out["history"] + out["history_env"] + out["logons"]["auditd"] + out["logons"]["lastlog"]
                    + out["logs"]["empty"] + out["logs"]["backdated"] if r.get("level") == "bad"])
        + (1 if out["logons"]["wtmp_file"] else 0),
        "warn": len([r for r in out["history"] + out["logs"]["backdated"] if r.get("level") == "warn"])
        + len(out["logs"]["ended_early"]) + len(out["logs"]["silent"]),
        "sigma": len(out["sigma"]), "history_files": len(out["history"]), "flagged_history": len(lv(out["history"]))}
    return out


__all__ = ["read_tracks"]
