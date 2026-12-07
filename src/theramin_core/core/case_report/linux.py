"""A Linux host's pages (a UAC collection: th_linux_system_parser.py, th_utmp_parser.py, th_linux_persistence_parser.py,
th_shell_history_parser.py, th_bodyfile_parser.py, and its /var/log through th_log_load.py --host).

read_kinds: each host's kind (windows, linux, network) from the parsers its records came from.
read_linux: per Linux host, what its pages show -- system and collection, accounts and sudo rules, logins (wtmp,
btmp, lastlog), SSH logons and sudo commands from its auth logs, auditd's records (audit.log: logins, commands,
keystrokes, account and security changes, SELinux denials), a live collection's processes and sockets, persistence, shell history, and files worth a look
from the bodyfile (executables in temporary folders, SUID/SGID files, recent changes in system folders), and what the
GTFOBins catalogue says about those (gtfobins.py: the "gtfobins" key), and failed logons followed by a logon from the
same address (linux_bruteforce.py: "logon_after_failures"), SigmaHQ's Linux rules' hits (linux_sigma.py: "sigma"), signs of covering tracks (linux_tracks.py: "tracks"), and rkhunter's rootkit files in the bodyfile (linux_rootkits.py:
"rootkits").
Aggregates
and capped lists, read with SQL: a bodyfile's hundreds of thousands of entries never come into memory.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any, Optional

from .gtfobins import read_gtfobins
from .linux_bruteforce import logon_after_failures
from .linux_sigma import run as sigma_run
from .linux_tracks import read_tracks
from .linux_rootkits import read_rootkits

LINUX_PARSERS = {"linux_system", "utmp", "linux_persistence", "linux_live", "shell_history", "bodyfile", "journal"}
NETWORK_HOST = "Network"
LOGINS_MAX = 3000
HISTORY_MAX = 20000
FILES_MAX = 2000
RECENT_DAYS = 14
# Where a recent change matters: the system's own folders and the homes (not caches, package databases, logs)
SYSTEM_PREFIXES = ("/etc/", "/usr/bin/", "/usr/sbin/", "/usr/local/", "/bin/", "/sbin/", "/usr/lib/systemd/",
                   "/lib/systemd/", "/root/", "/home/", "/opt/", "/boot/", "/var/spool/cron/", "/usr/lib/x86_64-linux-gnu/security/")
SKIP_IN_HOMES = ("/.cache/", "/.local/share/Trash/", "/.mozilla/", "/.config/google-chrome/", "/.config/chromium/",
                 "/snap/", "/.vscode", "/node_modules/", "/.git/", "/.venv/", "/__pycache__/", "/site-packages/")
TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")
# where SUID/SGID programs are expected: the system's own, snaps', and container images' layers (their own /usr/bin)
SUID_USUAL = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/libexec/", "/snap/", "/opt/google/",
              "/var/lib/containerd/", "/var/lib/docker/", "/var/lib/snapd/")


def _j(v: Any) -> Any:
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def _data(d) -> dict:
    d = _j(d) if not isinstance(d, dict) else d
    return {k: _j(v) for k, v in (d or {}).items()} if isinstance(d, dict) else {}


def _s(field: str) -> str:
    return f"json_extract_string(data['{field}'], '$')"


WHEN = "strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ')"


def read_kinds(con) -> dict[str, str]:
    """{computer: windows | linux | network}: linux when a Linux parser wrote any of its records; network for the
    Network pseudo host, or a host whose only records are network logs; else windows."""
    out = {}
    for comp, parsers in con.execute("select computer_name, list(distinct parser) from records group by 1").fetchall():
        ps = set(parsers or [])
        if ps & LINUX_PARSERS:
            out[comp] = "linux"
        elif comp == NETWORK_HOST or (ps and ps <= {"netlog"}):
            out[comp] = "network"
        else:
            out[comp] = "windows"
    return out


def _rows(con, sql: str, params=()) -> list[tuple]:
    return con.execute(sql, list(params)).fetchall()


def read_linux(con, kinds: dict[str, str]) -> dict:
    hosts = [c for c, k in kinds.items() if k == "linux"]
    out: dict = {}
    for comp in hosts:
        out[comp] = _read_one(con, comp)
        out[comp]["gtfobins"] = read_gtfobins(con, comp, out[comp])
        out[comp]["logon_after_failures"] = logon_after_failures(out[comp])
        out[comp]["sigma"] = sigma_run(con, comp, out[comp])
        out[comp]["tracks"] = read_tracks(con, comp, out[comp])
        out[comp]["rootkits"] = read_rootkits(con, comp)
    return out


def _read_one(con, comp: str) -> dict:
    h: dict = {"system": {}, "collection": {}, "accounts": [], "sudo_rules": [], "logins": [], "boots": [],
               "failed_logins": [], "failed_total": 0, "ssh_accepted": [], "ssh_failed": [], "ssh_failed_total": 0,
               "sudo_commands": [], "persistence": defaultdict(list), "history": [], "history_total": 0,
               "temp_executables": [], "suid": [], "recent_changes": [], "recent_window": None, "audit": {},
               "processes": [], "connections": [], "packages": [], "package_checks": [], "mounts": [], "block_devices": [],
               "containers": [], "container_changes": [], "container_images": [], "interfaces": [], "routes": [],
               "neighbors": [], "firewall": [], "firewall_rulesets": [], "dns": []}
    p = [comp]
    for at, d in _rows(con, "select artifact_type, data from records where computer_name = ? and artifact_type in "
                            "('linux:system', 'linux:collection')", p):
        h["system" if at == "linux:system" else "collection"] = {k: v for k, v in _data(d).items() if k not in ("ecs", "summary")}
    for d, doc in _rows(con, "select data, doc_id from records where computer_name = ? and artifact_type = 'linux:account' "
                             "order by try_cast(json_extract_string(data['uid'], '$') as bigint)", p):
        a = {k: v for k, v in _data(d).items() if k not in ("ecs", "summary")}
        a["_doc"] = doc
        h["accounts"].append(a)
    for d, when, doc in _rows(con, f"select data, {WHEN}, doc_id from records where computer_name = ? and "
                                   "artifact_type = 'linux:sudo_rule'", p):
        d = _data(d)
        h["sudo_rules"].append({"rule": d.get("rule"), "file": d.get("file"), "modified": when, "_doc": doc})
    # wtmp / utmp / lastlog
    for at, d, when, user, doc in _rows(con, f"select artifact_type, data, {WHEN}, \"user\", doc_id from records where computer_name = ? "
                                             "and artifact_type in ('utmp:login', 'utmp:logged_in', 'lastlog:last_login') "
                                             f"order by timestamp_utc desc nulls last limit {LOGINS_MAX}", p):
        d = _data(d)
        h["logins"].append({"time": when, "user": user or d.get("user"), "line": d.get("line"), "from": d.get("host") or d.get("address"),
                            "address": d.get("address"), "kind": {"utmp:login": "login (wtmp)", "utmp:logged_in": "logged in now (utmp)",
                                                                  "lastlog:last_login": "last login (lastlog)"}[at],
                            "file": d.get("file"), "_doc": doc})
    for at, d, when, doc in _rows(con, f"select artifact_type, data, {WHEN}, doc_id from records where computer_name = ? and artifact_type in "
                                       "('utmp:boot', 'utmp:shutdown') order by timestamp_utc desc nulls last limit 1000", p):
        d = _data(d)
        h["boots"].append({"time": when, "event": "boot" if at == "utmp:boot" else "shutdown", "kernel": d.get("host"), "_doc": doc})
    for user, frm, n, first, last in _rows(con, f"select coalesce(\"user\", {_s('user')}), coalesce({_s('address')}, {_s('host')}), "
                                               f"count(*), min({WHEN}), max({WHEN}) from records where computer_name = ? and "
                                               "artifact_type = 'utmp:failed_login' group by all order by 3 desc limit 1000", p):
        h["failed_logins"].append({"user": user, "from": frm, "count": n, "first": first, "last": last})
    h["failed_total"] = sum(r["count"] for r in h["failed_logins"])
    _read_auth(con, comp, h)
    _read_audit(con, comp, h)
    _read_live(con, comp, h)
    for at, d, when, user, doc in _rows(con, f"select artifact_type, data, {WHEN}, \"user\", doc_id from records where computer_name = ? "
                                             "and artifact_type like 'linux_persistence:%' order by artifact_type, source_path", p):
        d = {k: v for k, v in _data(d).items() if k != "ecs"}
        d.update({"modified": when, "_doc": doc, "user": user})
        h["persistence"][at.split(":", 1)[1]].append(d)
    h["persistence"] = dict(h["persistence"])
    h["history_total"] = con.execute("select count(*) from records where computer_name = ? and artifact_type like 'shell_history:%'", p).fetchone()[0]
    for at, d, when, doc in _rows(con, f"select artifact_type, data, {WHEN}, doc_id from records where computer_name = ? and "
                                       f"artifact_type like 'shell_history:%' order by {_s('file')}, "
                                       f"try_cast({_s('order')} as bigint) limit {HISTORY_MAX}", p):
        d = _data(d)
        h["history"].append({"user": d.get("user"), "shell": d.get("shell"), "order": d.get("order"), "command": d.get("command"),
                             "time": when, "file": d.get("file"), "file_modified": d.get("file_modified"), "_doc": doc})
    _read_files(con, comp, h)
    return h


# --- auth logs (the host's own /var/log, loaded as netlog records, and the systemd journal's entries for the times
# those don't cover, th_journal_parser.py, written in the same form): sshd's logons, sudo's commands ---------------
# OpenSSH's own messages (sshd auth2.c / auth.c): "Accepted <method> for <user> from <address> port <port> ...",
# "Failed <method> for [invalid user ]<user> from <address> port <port> ...", "Invalid user <user> from <address>";
# sudo's: "<user> : TTY=<tty> ; PWD=<dir> ; USER=<target> ; COMMAND=<command>".
_ACCEPTED = r"Accepted (\S+) for (\S+) from (\S+) port (\d+)"
_FAILED = r"Failed (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)"
_SUDO = r"sudo: +(\S+) : (?:.*?; )?(?:TTY=(\S+) ; )?PWD=(.*?) ; USER=(\S+) ; (?:.*?; )?COMMAND=(.*)$"


def _read_auth(con, comp: str, h: dict) -> None:
    base = "from records where computer_name = ? and parser in ('netlog', 'journal')"
    for when, method, user, frm, port, doc in _rows(con, f"select {WHEN}, regexp_extract(message, '{_ACCEPTED}', 1), "
                                                         f"regexp_extract(message, '{_ACCEPTED}', 2), regexp_extract(message, '{_ACCEPTED}', 3), "
                                                         f"regexp_extract(message, '{_ACCEPTED}', 4), doc_id {base} and "
                                                         f"regexp_matches(message, '{_ACCEPTED}') order by timestamp_utc desc nulls last "
                                                         f"limit {LOGINS_MAX}", [comp]):
        h["ssh_accepted"].append({"time": when, "user": user, "method": method, "from": frm, "port": port, "_doc": doc})
    for user, invalid, frm, n, first, last in _rows(con, f"select regexp_extract(message, '{_FAILED}', 3), "
                                                        f"max(regexp_extract(message, '{_FAILED}', 2)) <> '', "
                                                        f"regexp_extract(message, '{_FAILED}', 4), count(*), min({WHEN}), max({WHEN}) {base} and "
                                                        f"regexp_matches(message, '{_FAILED}') group by 1, 3 order by 4 desc limit 1000", [comp]):
        h["ssh_failed"].append({"user": user, "invalid_user": bool(invalid), "from": frm, "count": n, "first": first, "last": last})
    h["ssh_failed_total"] = sum(r["count"] for r in h["ssh_failed"])
    for when, user, tty, pwd, target, cmd, doc in _rows(con, f"select {WHEN}, regexp_extract(message, '{_SUDO}', 1), "
                                                             f"regexp_extract(message, '{_SUDO}', 2), regexp_extract(message, '{_SUDO}', 3), "
                                                             f"regexp_extract(message, '{_SUDO}', 4), regexp_extract(message, '{_SUDO}', 5), doc_id "
                                                             f"{base} and regexp_matches(message, '{_SUDO}') order by timestamp_utc desc nulls last "
                                                             f"limit {LOGINS_MAX}", [comp]):
        h["sudo_commands"].append({"time": when, "user": user, "tty": tty or None, "pwd": pwd, "as": target, "command": cmd, "_doc": doc})


# --- a live collection's processes and sockets (th_linux_live_parser.py) ---------------------------------------
LIVE_MAX = 5000


# packages, storage, containers and network settings (live_config.py), and how many of each to keep
CONFIG_TYPES = (("linux:package", "packages", 30000), ("linux:package_check", "package_checks", 5000),
                ("linux:mount", "mounts", 2000), ("linux:block_device", "block_devices", 2000),
                ("linux:container", "containers", 2000), ("linux:container_change", "container_changes", 5000),
                ("linux:container_image", "container_images", 2000), ("linux:interface", "interfaces", 1000),
                ("linux:route", "routes", 2000), ("linux:neighbor", "neighbors", 2000), ("linux:firewall_rule", "firewall", 5000),
                ("linux:firewall_ruleset", "firewall_rulesets", 10), ("linux:dns", "dns", 100))


def _read_live(con, comp: str, h: dict) -> None:
    for at, key, cap in CONFIG_TYPES:
        for d, when, doc in _rows(con, f"select data, {WHEN}, doc_id from records where computer_name = ? and artifact_type = ? "
                                       f"order by doc_id limit {cap}", [comp, at]):
            r = {k: v for k, v in _data(d).items() if k not in ("ecs", "summary")}
            r.update({"_doc": doc, "_time": when})
            h[key].append(r)
    for at, key in (("linux:process", "processes"), ("linux:connection", "connections")):
        for d, doc in _rows(con, f"select data, doc_id from records where computer_name = ? and artifact_type = ? "
                                 f"order by try_cast({_s('pid')} as bigint) nulls last, doc_id limit {LIVE_MAX}", [comp, at]):
            r = {k: v for k, v in _data(d).items() if k not in ("ecs", "summary", "source", "ps_user")}
            r["_doc"] = doc
            h[key].append(r)


# --- auditd (audit.log, loaded with /var/log: th_log_load.py's key=value records, data.type = the record type) -----
# One event is the records with the same msg=audit(<time>:<serial>) (data.timestamp, data.audit_serial): an AVC's
# SYSCALL record names the program (exe) and its uid. auid is the login's own uid (4294967295: none, a service).
AUDIT_MAX = 3000
AUDIT_UNSET = "4294967295"
AUDIT_ACCOUNT_TYPES = ("ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "USER_MGMT", "GRP_MGMT", "USER_CHAUTHTOK",
                       "GRP_CHAUTHTOK", "CHUSER_ID", "CHGRP_ID", "USER_ROLE_CHANGE", "ACCT_LOCK", "ACCT_UNLOCK")
AUDIT_SECURITY_TYPES = ("MAC_STATUS", "MAC_POLICY_LOAD", "MAC_CONFIG_CHANGE", "CONFIG_CHANGE", "DAEMON_ABORT",
                        "ANOM_PROMISCUOUS", "ANOM_ABEND", "ANOM_LINK", "ANOM_EXEC", "ANOM_MK_EXEC", "ANOM_ADD_ACCT",
                        "ANOM_DEL_ACCT", "ANOM_MOD_ACCT", "ANOM_ROOT_TRANS", "ANOM_LOGIN_FAILURES", "ANOM_LOGIN_LOCATION")
AUDIT_AUTH_TYPES = ("USER_AUTH", "USER_ACCT", "USER_ERR")
# programs that ask for a password on the terminal. Their TTY record is a password when it is one typed line ended
# by Enter: an ssh session's own keystrokes are recorded under ssh too, and "yes" answers its host key question
PASSWORD_PROMPTS = {"sudo", "su", "passwd", "gpasswd", "chpasswd", "ssh", "scp", "sftp", "login", "mysql", "psql",
                    "ftp", "telnet", "kinit", "gpg", "htpasswd"}
_ONE_LINE = re.compile(r'^"((?:[^"\\]|\\.)*)",<(?:nl|ret)>$')


def _typed_at_prompt(comm: Optional[str], keys: Optional[str]) -> bool:
    m = _ONE_LINE.match(keys or "")
    return bool(comm in PASSWORD_PROMPTS and m and m[1].strip().lower() not in ("", "yes", "no", "y", "n"))
# a record's own pairs that say nothing more on the security list
_AUDIT_COMMON = {"type", "timestamp", "audit_serial", "pid", "uid", "auid", "ses", "subj", "ecs", "summary", "log_source",
                 "line", "hostname", "addr", "terminal", "res", "exe", "comm", "gid"}


def _domain(context: Optional[str]) -> Optional[str]:
    """An SELinux context's type (system_u:system_r:httpd_t:s0 -> httpd_t)."""
    p = (context or "").split(":")
    return p[2] if len(p) >= 3 else (context or None)


def _acting(d: dict) -> Optional[int]:
    """The uid of whoever acted: the login's (auid), else the process's own (a service has no login)."""
    for k in ("auid", "uid"):
        v = d.get(k)
        if v not in (None, "", AUDIT_UNSET, "-1"):
            try:
                return int(v)
            except ValueError:
                return None
    return None


def _audit_where(types) -> str:
    return "(" + ", ".join(f"'{t}'" for t in types) + ")"


def _read_audit(con, comp: str, h: dict) -> None:
    names = {str(a.get("uid")): a.get("user") for a in h["accounts"] if a.get("uid") is not None}

    def who(uid) -> Optional[str]:
        if uid in (None, "", AUDIT_UNSET, "-1"):
            return None
        return f"{names[uid]} ({uid})" if uid in names else f"uid {uid}"

    def place(addr, host):
        a = addr if addr not in (None, "?", "") else None
        return a or (host if host not in (None, "?", "") else None)

    # the host's audit records once: map_contains, not a JSON read of every log record, and the host's name inline
    # (a ? parameter here took 5 s instead of 0.3 s on 1 M log lines: the filter wasn't pushed into the scan)
    host = comp.replace("'", "''")
    con.execute("create or replace temp table th_audit as select timestamp_utc, doc_id, data from records where "
                f"computer_name = '{host}' and parser = 'netlog' and map_contains(data, 'audit_serial')")
    try:
        _read_audit_table(con, h, who, place)
    finally:
        con.execute("drop table if exists th_audit")


def _read_audit_table(con, h: dict, who, place) -> None:
    typ = _s("type")
    base = "from th_audit where true"
    p: list = []
    counts = dict(_rows(con, f"select {typ}, count(*) {base} group by 1", p))
    if not counts:
        return
    a: dict = {"total": sum(counts.values()), "types": dict(sorted(counts.items(), key=lambda x: -x[1]))}
    first, last = con.execute(f"select min({WHEN}), max({WHEN}) {base}", p).fetchone()
    a["first"], a["last"] = first, last

    def rows(types, fields, order="timestamp_utc desc nulls last, doc_id", limit=AUDIT_MAX):
        cols = ", ".join(_s(f) for f in fields)
        for r in _rows(con, f"select {WHEN}, doc_id, {cols} {base} and {typ} in {_audit_where(types)} "
                            f"order by {order} limit {limit}", p):
            yield r[0], r[1], dict(zip(fields, r[2:]))

    a["logins"] = []
    for when, doc, d in rows(("USER_LOGIN", "USER_LOGOUT"), ("type", "acct", "id", "auid", "exe", "terminal", "addr",
                                                              "hostname", "res", "ses")):
        a["logins"].append({"time": when, "event": "logout" if d["type"] == "USER_LOGOUT" else "login",
                            "account": d["acct"] or who(d["id"]) or who(d["auid"]), "result": d["res"], "program": d["exe"],
                            "terminal": d["terminal"], "from": place(d["addr"], d["hostname"]),
                            "session": None if d["ses"] == AUDIT_UNSET else d["ses"], "_doc": doc})
    a["auth_failed"] = []
    acct, addr, exe = _s("acct"), f"coalesce(nullif({_s('addr')}, '?'), nullif({_s('hostname')}, '?'))", _s("exe")
    for t, user, frm, prog, n, first, last in _rows(
            con, f"select {typ}, {acct}, {addr}, {exe}, count(*), min({WHEN}), max({WHEN}) {base} and "
                 f"{typ} in {_audit_where(AUDIT_AUTH_TYPES + ('USER_LOGIN',))} and {_s('res')} in ('failed', 'fail', '0') "
                 f"group by all order by 5 desc, 2, 3 limit 1000", p):
        a["auth_failed"].append({"type": t, "account": user if user not in (None, "?") else None, "from": frm, "program": prog,
                                 "count": n, "first": first, "last": last})
    a["auth_failed_total"] = sum(r["count"] for r in a["auth_failed"])
    a["commands"] = [{"time": when, "by": who(d["auid"]) or who(d["uid"]), "by_uid": _acting(d), "folder": d["cwd"],
                      "command": d["cmd"], "terminal": d["terminal"], "result": d["res"], "_doc": doc}
                     for when, doc, d in rows(("USER_CMD",), ("auid", "uid", "cwd", "cmd", "terminal", "res"))]
    a["keystrokes"] = []
    for when, doc, d in rows(("TTY", "USER_TTY"), ("type", "auid", "uid", "ses", "comm", "keys"),
                             order="timestamp_utc nulls last, try_cast(" + _s("audit_serial") + " as bigint), doc_id"):
        a["keystrokes"].append({"time": when, "by": who(d["auid"]) or who(d["uid"]), "by_uid": _acting(d), "session": d["ses"],
                                "program": d["comm"] if d["type"] == "TTY" else "(shell's command line)", "keys": d["keys"],
                                "password_prompt": d["type"] == "TTY" and _typed_at_prompt(d["comm"], d["keys"]), "_doc": doc})
    a["accounts"] = []
    for when, doc, d in rows(AUDIT_ACCOUNT_TYPES, ("type", "op", "acct", "id", "auid", "uid", "exe", "res", "subj")):
        a["accounts"].append({"time": when, "type": d["type"], "op": d["op"], "account": d["acct"] or who(d["id"]) or d["id"],
                              "by": who(d["auid"]) or who(d["uid"]), "by_uid": _acting(d), "program": d["exe"], "result": d["res"],
                              "domain": _domain(d["subj"]), "_doc": doc})
    a["security"] = []
    sec = list(AUDIT_SECURITY_TYPES)
    for when, doc, t, dd in _rows(con, f"select {WHEN}, doc_id, {typ}, data {base} and ({typ} in {_audit_where(sec)} or "
                                       f"{_s('avc_notice')} is not null) order by timestamp_utc desc nulls last, doc_id limit {AUDIT_MAX}", p):
        d = {k: v for k, v in _data(dd).items()}
        if d.get("avc_notice"):
            what = f"SELinux {d['avc_notice']} (systemd's notice)"
        elif t == "MAC_STATUS":
            what = f"SELinux enforcing {d.get('old_enforcing', '?')} -> {d.get('enforcing', '?')}"
            if str(d.get("enforcing")) == "0":
                what += " (permissive)"
        elif t == "ANOM_PROMISCUOUS":
            what = f"{d.get('dev', '?')} promiscuous mode {'on' if str(d.get('prom', '0')) != '0' else 'off'}"
        elif t == "ANOM_ABEND":
            what = f"{d.get('comm', '?')} ended abnormally: {d.get('reason', '?')} (signal {d.get('sig', '?')})"
        else:
            what = " ".join(f"{k}={v}" for k, v in d.items() if k not in _AUDIT_COMMON and not k.startswith("avc_"))
        a["security"].append({"time": when, "type": t, "what": what, "by": who(str(d.get("auid", ""))) or who(str(d.get("uid", ""))),
                              "program": d.get("exe") or d.get("comm"), "domain": _domain(d.get("subj")), "_doc": doc})
    # SELinux denials, one row per who did what to what; an AVC's program and uid from its event's SYSCALL record
    a["denials"] = []
    ts, sn = _s("timestamp"), _s("audit_serial")
    for t, dom, comm, prog, uid, perms, tclass, target, n, first, last, examples in _rows(
            con, f"""with avc as (select {typ} t, {ts} ts, {sn} sn, {_s('scontext')} sc, {_s('comm')} comm, {_s('exe')} exe,
                       {_s('uid')} uid, {_s('avc_permissions')} perms, {_s('tclass')} tclass, {_s('tcontext')} tc,
                       coalesce({_s('path')}, {_s('name')}, {_s('cmdline')}, {_s('laddr')}, {_s('dest')}) obj, timestamp_utc
                     {base} and {typ} in ('AVC', 'USER_AVC') and {_s('avc_result')} = 'denied'),
                 sc as (select {ts} ts, {sn} sn, any_value({_s('exe')}) exe, any_value({_s('uid')}) uid, any_value({_s('comm')}) comm
                     {base} and {typ} = 'SYSCALL' group by 1, 2)
                 select avc.t, split_part(avc.sc, ':', 3), coalesce(avc.comm, sc.comm), coalesce(sc.exe, avc.exe),
                        coalesce(sc.uid, avc.uid), avc.perms, avc.tclass, split_part(avc.tc, ':', 3), count(*),
                        min(strftime(avc.timestamp_utc, '%Y-%m-%dT%H:%M:%SZ')), max(strftime(avc.timestamp_utc, '%Y-%m-%dT%H:%M:%SZ')),
                        list_sort(list(distinct avc.obj) filter (where avc.obj is not null))[1:5]
                 from avc left join sc on sc.ts = avc.ts and sc.sn = avc.sn
                 group by all order by 9 desc, 2, 4, 6, 7, 8 limit 1000"""):
        a["denials"].append({"type": t, "domain": dom or None, "program": prog or comm, "comm": comm, "uid": who(uid),
                             "permissions": perms, "class": tclass, "target": target or None, "count": n, "first": first,
                             "last": last, "examples": examples or []})
    a["denials_total"] = sum(r["count"] for r in a["denials"])
    h["audit"] = a


# --- the bodyfile: files worth a look ---------------------------------------------------------------------------
def _read_files(con, comp: str, h: dict) -> None:
    path, mode = _s("path"), _s("mode")
    base = f"from records where computer_name = ? and artifact_type = 'linux:file'"
    cols = (f"{path}, {mode}, {_s('owner')}, try_cast({_s('size')} as bigint), {_s('modified')}, {_s('changed')}, "
            f"{_s('born')}, {_s('accessed')}, doc_id")

    def row(r):
        p, m, owner, size, modified, changed, born, accessed, doc = r
        return {"path": p, "mode": m, "owner": owner, "size": size, "modified": modified, "changed": changed, "born": born,
                "accessed": accessed, "_doc": doc}
    temp = " or ".join(f"starts_with({path}, '{x}')" for x in TEMP_PREFIXES)
    h["temp_executables"] = [row(r) for r in _rows(con, f"select {cols} {base} and ({temp}) and starts_with({mode}, '-') "
                                                        f"and regexp_matches({mode}, '^.{{3}}[xs]|^.{{6}}[xs]|^.{{9}}[xt]') "
                                                        f"order by {_s('modified')} desc limit {FILES_MAX}", [comp])]
    h["suid"] = [dict(row(r), usual=any((r[0] or "").startswith(x) for x in SUID_USUAL))
                 for r in _rows(con, f"select {cols} {base} and starts_with({mode}, '-') and "
                                     f"(substr({mode}, 4, 1) in ('s', 'S') or substr({mode}, 7, 1) in ('s', 'S')) "
                                     f"order by {path} limit {FILES_MAX}", [comp])]
    end = (h["collection"] or {}).get("finished") or (h["collection"] or {}).get("started")
    if not end:
        end = con.execute(f"select max({_s('changed')}) {base}", [comp]).fetchone()[0]
    if not end:
        return
    h["recent_window"] = {"days": RECENT_DAYS, "until": end}
    sys_paths = " or ".join(f"starts_with({path}, '{x}')" for x in SYSTEM_PREFIXES)
    skip = " or ".join(f"contains({path}, '{x}')" for x in SKIP_IN_HOMES)
    h["recent_changes"] = [row(r) for r in _rows(
        con, f"select {cols} {base} and ({sys_paths}) and not ({skip}) and starts_with({mode}, '-') and "
             f"greatest({_s('modified')}, {_s('changed')}) >= strftime(cast(? as timestamp) - interval {RECENT_DAYS} day, "
             f"'%Y-%m-%dT%H:%M:%SZ') order by greatest({_s('modified')}, {_s('changed')}) desc limit {FILES_MAX}",
        [comp, end.replace("Z", "")])]


def linux_section(recs: dict) -> Optional[dict]:
    """The Linux pages' data, or None for a host that isn't a Linux one."""
    return recs.get("_linux")
