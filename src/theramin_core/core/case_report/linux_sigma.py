"""SigmaHQ's Linux rules (sigma_rules.py) run on what a Linux host's records hold, for the Sigma page and Start here.

Each kind of data is a source with the Sigma fields it can fill; a rule runs on a source only when the source has
every field the rule reads (a rule on ParentImage isn't run on shell history, where there is no parent: it is listed
as not run there, never passed):

- process_creation rules: a live collection's processes (Image, CommandLine, ParentImage, ParentCommandLine, User,
  CurrentDirectory), sudo's commands from the auth logs and auditd's USER_CMD (the command, its folder; sudo as the
  parent), and shell history: every distinct command line, with each command of a pipeline or list (a | b; a && b)
  and the program behind sudo, env, nohup and the like as its own event; Image is the program as typed (a bare name as
  /name, so endswith '/curl' matches curl), CommandLine the command from there, User the history's owner.
- auditd rules: audit.log's records, one at a time, with auditd's hex-encoded values decoded (EXECVE's arguments,
  PATH's name, PROCTITLE, USER_CMD's cmd) and SYSCALL's name from its number and arch (audit_syscalls.py) when the
  log has only the number. A rule's text keywords match the record's key=value pairs.
- keyword rules (product linux with no service or with sshd, auth, syslog, cron, sudo, vsftpd, clamav, guacamole):
  the host's log lines (the Logs step's and the journal's), those of the service's program or file; with no service,
  every line and every shell history command too. sudo's lines give USER, COMMAND, PWD and TTY. Web requests (parsed,
  or a web server's lines in syslog) are left out: their text is what a client asked for (a URL with "rsync " in it
  matched Remote File Copy on a real server), which Sigma's webserver rules read.
- file_event rules: the bodyfile's files (TargetFilename; a rule naming the writing process can't run): a file that
  exists now matches whenever it was made, so its times are shown.
- network_connection rules: a live collection's sockets with their processes (Image, DestinationIp, DestinationPort,
  SourceIp, SourcePort).

Hits are kept per rule and source, one per distinct event (its count, first time, a record), at most HITS_PER_RULE.
"""
from __future__ import annotations

import binascii
import shlex
import json
import re
from typing import Iterator, Optional

from theramin_core.core import sigma_rules as SR
from theramin_core.core.audit_syscalls import SYSCALLS

HITS_PER_RULE = 200
TEXT_CHARS = 2000
LEVELS = ("critical", "high", "medium", "low", "informational")
PROCESS_FIELDS = {
    "process (live)": {"Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "CurrentDirectory"},
    "sudo (auth log)": {"Image", "CommandLine", "ParentImage", "User", "CurrentDirectory"},
    "auditd USER_CMD": {"Image", "CommandLine", "ParentImage", "CurrentDirectory"},
    "shell history": {"Image", "CommandLine", "User"},
}
FILE_FIELDS = {"TargetFilename"}
CONNECTION_FIELDS = {"Image", "DestinationIp", "DestinationPort", "SourceIp", "SourcePort"}
SUDO_FIELDS = {"USER", "COMMAND", "PWD", "TTY"}
# programs that run the next one, with their options that take an argument (sudo(8), env(1), timeout(1), nice(1),
# ionice(1), xargs(1), doas(1)) and the arguments before the program (timeout's duration, chroot's root)
WRAPPERS = {"sudo": "ugCDhprtUTRc", "doas": "uC", "nohup": "", "exec": "a", "time": "fo", "timeout": "sk", "nice": "n",
            "ionice": "cnp", "stdbuf": "ioe", "command": "", "env": "uCS", "setsid": "", "chroot": "", "xargs": "IdEsLnPa"}
WRAPPER_ARGS = {"timeout": 1, "chroot": 1}
LONG_ARGS = {"sudo": {"user", "group", "chdir", "host", "prompt", "role", "type", "other-user", "close-from", "command-timeout"},
             "env": {"unset", "chdir", "split-string"}, "timeout": {"signal", "kill-after"}, "nice": {"adjustment"},
             "xargs": {"max-args", "max-procs", "delimiter", "max-lines", "arg-file", "eof", "max-chars"},
             "ionice": {"class", "classdata", "pid"}, "doas": set()}
# a command line given as an argument: su -c '...', sh -c '...' (the child a process tree would show)
COMMAND_ARG = {"su": "-c", "sh": "-c", "bash": "-c", "dash": "-c", "zsh": "-c", "ksh": "-c"}
# a service's lines: by the program that wrote them (syslog.app), else by the file's name
SERVICE_APPS = {"sshd": ("sshd",), "cron": ("cron", "crond", "anacron"), "sudo": ("sudo",), "vsftpd": ("vsftpd",),
                "clamav": ("clamd", "freshclam", "clamav", "clamscan"), "guacamole": ("guacd", "guacamole")}
SERVICE_FILES = {"auth": re.compile(r"(^|/)(auth\.log|secure)[^/]*$"), "syslog": re.compile(r"(^|/)(syslog|messages)[^/]*$"),
                 "vsftpd": re.compile(r"(^|/)vsftpd[^/]*$"), "clamav": re.compile(r"(^|/)(clam|freshclam)[^/]*$")}
# a web server's requests (parsed, or its lines in syslog) aren't the system's logs: their text is what a client asked
# for (a URL with "rsync " in it); Sigma reads them with its webserver rules
WEB_SERVERS = ("httpd", "apache2", "nginx", "lighttpd")
# auditd's fields that say what happened, first in a hit's text
AUDIT_FIRST = ("type", "SYSCALL", "exe", "comm", "key", "name", "cmd", "proctitle", "a0", "a1", "a2", "a3", "a4", "a5",
               "unit", "acct", "op", "res", "success", "uid", "auid", "euid", "cwd")
_SUDO_LINE = re.compile(r"(?:TTY=(?P<TTY>\S+) ; )?PWD=(?P<PWD>.*?) ; USER=(?P<USER>\S+) ; (?:.*?; )?COMMAND=(?P<COMMAND>.*)$")
_HEX = re.compile(r"^(?:[0-9A-F]{2})+$")
_HEX_FIELDS = re.compile(r"^(a\d+|name|proctitle|cmd)$")


def _s(field: str) -> str:
    return f"json_extract_string(data['{field}'], '$')"


WHEN = "strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ')"


# ---------------------------------------------------------------------------
# Prefiltering in DuckDB: only rows one of the rules could match come to Python (sigma_rules.Rule.prefilter, exact)

AUDIT_ANCHORS = {"type", "key", "exe", "comm"}          # stored as auditd wrote them (decoding changes the others)
LOG_ANCHORS = {"", "USER", "COMMAND", "PWD", "TTY"}      # all read from the line's text
FILE_ANCHORS = {"TargetFilename"}
_OPTS = {"full": "is", "search": "cs", "search_i": "is"}


def where(rules: list, fields: set, expr, exists=None) -> Optional[tuple[str, list]]:
    """(SQL condition, its parameters) that every row a rule could match meets, or None (read every row). expr(field)
    -> (SQL expression, whether a whole match must be a search: the expression holds more than the field)."""
    parts, params, seen = [], [], set()
    groups: dict = {}          # (function, SQL expression, options) -> sources: one alternation each
    for r in rules:
        pf = r.prefilter(fields, exists=exists is not None)
        if pf is None:
            return None
        for field, srcs, mode in pf:
            if mode == "exists":
                key = ("exists", field)
                if key not in seen:
                    seen.add(key)
                    parts.append(exists(field))
                continue
            e, wider = expr(field)
            for src in srcs:
                key = (field, src, mode)
                if key in seen:
                    continue
                seen.add(key)
                fn = "regexp_full_match" if mode == "full" and not wider else "regexp_matches"
                groups.setdefault((fn, e, _OPTS[mode]), []).append(src)
    for (fn, e, opts), srcs in groups.items():
        parts.append(f"{fn}({e}, ?, '{opts}')")
        params.append("|".join(f"(?:{x})" for x in srcs))
    return ("(" + " or ".join(parts) + ")", params) if parts else ("false", [])


def _rows(con, sql: str, params: list, filt: Optional[tuple]) -> list:
    """The query with the prefilter, or without it when DuckDB can't read one of its patterns."""
    if filt:
        try:
            return con.execute(f"{sql} and {filt[0]}", params + filt[1]).fetchall()
        except Exception:   # noqa: BLE001 -- a |re DuckDB's engine doesn't take: every row instead
            pass
    return con.execute(sql, params).fetchall()


# ---------------------------------------------------------------------------
# Shell command lines -> process events

def split_commands(line: str) -> list[str]:
    """A command line's commands: split at |, ||, &&, ; and & outside quotes (each kept as written)."""
    out, cur, q, i = [], [], None, 0
    while i < len(line):
        c = line[i]
        if q:
            cur.append(c)
            if c == "\\" and q == '"' and i + 1 < len(line):
                cur.append(line[i + 1])
                i += 1
            elif c == q:
                q = None
        elif c in "'\"":
            q = c
            cur.append(c)
        elif c == "\\" and i + 1 < len(line):
            cur.append(c + line[i + 1])
            i += 1
        elif c in "|;&":
            two = line[i:i + 2]
            if "".join(cur).strip():
                out.append("".join(cur).strip())
            cur = []
            i += 2 if two in ("||", "&&") else 1
            continue
        else:
            cur.append(c)
        i += 1
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def _image(word: str) -> str:
    return word if "/" in word else "/" + word


def _after_wrapper(name: str, words: list[str]) -> int:
    """How many words the wrapper's options and arguments take before the program it runs."""
    takes, i = WRAPPERS.get(name, ""), 0
    while i < len(words):
        w = words[i]
        if w == "--":
            i += 1
            break
        if re.match(r"^\w+=", w) and name in ("env", "sudo"):
            i += 1
            continue
        if not w.startswith("-") or w == "-":
            break
        opt = w.lstrip("-")
        if w.startswith("--"):
            i += 2 if "=" not in w and opt in LONG_ARGS.get(name, ()) else 1
            continue
        # -u root, -uroot, -nu root: an option letter that takes an argument, last in the cluster, takes the next word
        j = next((k for k, c in enumerate(opt) if c in takes), None)
        i += 2 if j is not None and j == len(opt) - 1 else 1
    return i + WRAPPER_ARGS.get(name, 0)


def command_events(line: str, depth: int = 0) -> list[dict]:
    """The process events a typed command line stands for: the line itself, each command of it, the program each
    wrapper (sudo, env, nohup ...) runs, and a command line given to su -c or sh -c, with Image and CommandLine."""
    out, seen = [], set()

    def add(cmdline: str, first: str):
        key = (cmdline, first)
        if first and key not in seen:
            seen.add(key)
            out.append({"Image": _image(first), "CommandLine": cmdline})
    for seg in [line] + split_commands(line):
        words = seg.split()
        while words and re.match(r"^\w+=", words[0]):       # VAR=value cmd
            words = words[1:]
        if not words:
            continue
        rest = seg[seg.find(words[0]):]
        add(rest, words[0])
        while words:
            name = words[0].rsplit("/", 1)[-1]
            if name in COMMAND_ARG and depth < 3:
                try:
                    toks = shlex.split(rest)
                except ValueError:
                    toks = []
                if COMMAND_ARG[name] in toks[1:-1]:
                    inner = toks[toks.index(COMMAND_ARG[name], 1) + 1]
                    for ev in command_events(inner, depth + 1):
                        add(ev["CommandLine"], ev["Image"])
                break
            if name not in WRAPPERS:
                break
            n = _after_wrapper(name, words[1:])
            nxt = words[1 + n:]
            if not nxt:
                break
            # the rest of the line from the program on, as typed
            pos = 0
            for w in words[:1 + n]:
                pos = rest.find(w, pos) + len(w)
            rest = rest[rest.find(nxt[0], pos):]
            words = nxt
            add(rest, words[0])
    return out


# ---------------------------------------------------------------------------
# Sources

def _hist_lines(con, comp: str) -> list[tuple]:
    cmd = _s("command")
    return con.execute(
        f"select {cmd}, {_s('user')}, count(*), strftime(min(timestamp_utc), '%Y-%m-%dT%H:%M:%SZ'), min(doc_id) "
        f"from records where computer_name = ? and artifact_type like 'shell_history:%' and {cmd} is not null "
        "group by 1, 2", [comp]).fetchall()


def process_events(con, comp: str, h: dict) -> Iterator[tuple[str, dict, dict]]:
    """(source, Sigma event, what to show) for the process_creation rules."""
    procs = h.get("processes") or []
    by_pid = {p.get("pid"): p for p in procs if p.get("pid") is not None}
    for p in procs:
        if p.get("kernel_thread"):
            continue
        parent = by_pid.get(p.get("ppid")) or {}
        ev = {"Image": p.get("exe"), "CommandLine": p.get("command"), "ParentImage": parent.get("exe"),
              "ParentCommandLine": parent.get("command"), "User": p.get("user"), "CurrentDirectory": p.get("cwd")}
        yield "process (live)", ev, {"time": p.get("started"), "user": p.get("user"), "text": p.get("command") or p.get("exe"),
                                     "_doc": p.get("_doc")}
    for r in h.get("sudo_commands") or []:
        cmd = r.get("command") or ""
        first = cmd.split()[0] if cmd.split() else None
        ev = {"Image": first, "CommandLine": cmd, "ParentImage": "/usr/bin/sudo", "User": r.get("as"),
              "CurrentDirectory": r.get("pwd")}
        yield "sudo (auth log)", ev, {"time": r.get("time"), "user": r.get("user"), "text": cmd, "_doc": r.get("_doc")}
    for r in (h.get("audit") or {}).get("commands") or []:
        cmd = r.get("command") or ""
        first = cmd.split()[0] if cmd.split() else None
        ev = {"Image": first, "CommandLine": cmd, "ParentImage": "/usr/bin/sudo", "CurrentDirectory": r.get("folder")}
        yield "auditd USER_CMD", ev, {"time": r.get("time"), "user": r.get("by"), "text": cmd, "_doc": r.get("_doc")}
    for line, user, n, first, doc in _hist_lines(con, comp):
        show = {"time": first, "user": user, "text": line, "_doc": doc, "count": n}
        for ev in command_events(line):
            ev["User"] = user
            yield "shell history", ev, show


def _decode(k: str, v):
    if isinstance(v, str) and _HEX_FIELDS.match(k) and len(v) >= 2 and _HEX.match(v):
        try:
            b = binascii.unhexlify(v)
        except binascii.Error:
            return v
        return b.replace(b"\x00", b" ").decode("utf-8", errors="backslashreplace").strip()
    return v


def audit_event(d: dict) -> dict:
    """An audit record's fields as auditd means them (see the module's docstring)."""
    t = d.get("type")
    ev = {}
    for k, v in d.items():
        if k in ("ecs", "summary", "log_source", "line"):
            continue
        if t in ("EXECVE", "PATH", "PROCTITLE", "USER_CMD"):
            v = _decode(k, v)
        ev[k] = v
    if t == "SYSCALL" and not ev.get("SYSCALL"):
        name = SYSCALLS.get(str(ev.get("arch") or "").lower(), {}).get(int(ev["syscall"])) \
            if str(ev.get("syscall") or "").isdigit() else None
        if name:
            ev["SYSCALL"] = name
    return ev


def audit_events(con, comp: str, rules: list) -> Iterator[tuple[str, dict, dict]]:
    if not rules:
        return
    host = comp.replace("'", "''")
    filt = where(rules, AUDIT_ANCHORS, lambda f: (_s(f), False),
                 exists=lambda f: "(" + _s("type") + " = 'SYSCALL' or map_contains(data, 'SYSCALL'))" if f == "SYSCALL"
                 else f"map_contains(data, '{f}')" if re.fullmatch(r"[\w.-]+", f) else "true")
    # the host's name inline: a ? parameter here kept DuckDB from pushing the filter into the scan (linux.py's note)
    rows = _rows(con, f"select {WHEN}, doc_id, data from records where computer_name = '{host}' and parser = 'netlog' "
                      "and map_contains(data, 'audit_serial')", [], filt)
    for when, doc, data in rows:
        d = {k: (json.loads(v) if isinstance(v, str) else v) for k, v in (data or {}).items()}
        d = {k: (str(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else v) for k, v in d.items()}
        ev = audit_event(d)
        text = " ".join(f"{k}={v}" for k, v in ev.items() if isinstance(v, str))
        shown = " ".join(f"{k}={ev[k]}" for k in AUDIT_FIRST if isinstance(ev.get(k), str)) + " " + \
            " ".join(f"{k}={v}" for k, v in ev.items() if isinstance(v, str) and k not in AUDIT_FIRST)
        who = ev.get("auid") if ev.get("auid") not in (None, "4294967295") else ev.get("uid")
        yield "auditd", ev, {"time": when, "user": f"uid {who}" if who else None, "text": shown, "_doc": doc, "_text": text}


def _in_service(service: Optional[str], app: Optional[str], path: Optional[str]) -> bool:
    if service is None:
        return True
    a = (app or "").lower()
    if service in SERVICE_APPS and a in SERVICE_APPS[service]:
        return True
    rx = SERVICE_FILES.get(service)
    return bool(rx and path and rx.search(path))


def log_events(con, comp: str, h: dict, rules: list) -> Iterator[tuple[str, dict, dict]]:
    """("log", event, show) for each log line, the event carrying _service tests; shell history lines for rules with
    no service."""
    if not rules:
        return
    filt = where(rules, LOG_ANCHORS, lambda f: ("message", True))
    rows = _rows(con, f"select {WHEN}, doc_id, message, source_path, {_s('syslog.app')}, \"user\" from records "
                      "where computer_name = ? and parser in ('netlog', 'journal') and not map_contains(data, 'audit_serial') "
                      f"and artifact_type <> 'netlog:web_request' and coalesce(lower({_s('syslog.app')}), '') not in "
                      f"({', '.join(repr(a) for a in WEB_SERVERS)})", [comp], filt)
    for when, doc, msg, path, app, user in rows:
        text = (msg or "").split(": ", 1)[1] if (msg or "").startswith(("netlog:", "journal:")) else (msg or "")
        ev = {"_app": app, "_path": path}
        if (app or "").lower() == "sudo":
            m = _SUDO_LINE.search(text)
            if m:
                ev.update({k: v for k, v in m.groupdict().items() if v is not None})
        yield "logs", ev, {"time": when, "user": user, "text": text, "_doc": doc, "_text": text}
    for line, user, n, first, doc in _hist_lines(con, comp):
        yield "shell history (as a log)", {"_app": None, "_path": None, "_history": True}, \
            {"time": first, "user": user, "text": line, "_doc": doc, "count": n, "_text": line}


def file_events(con, comp: str, rules: list) -> Iterator[tuple[str, dict, dict]]:
    if not rules:
        return
    filt = where(rules, FILE_ANCHORS, lambda f: (_s("path"), False))
    for path, born, changed, modified, owner, doc in _rows(
            con, f"select {_s('path')}, {_s('born')}, {_s('changed')}, {_s('modified')}, {_s('owner')}, doc_id from records "
                 "where computer_name = ? and artifact_type = 'linux:file'", [comp], filt):
        when = born if born and not born.startswith("1970") else changed
        yield "files (bodyfile)", {"TargetFilename": path}, {"time": when, "user": owner, "text": path, "_doc": doc,
                                                             "times": {"born": born, "changed": changed, "modified": modified}}


def connection_events(h: dict) -> Iterator[tuple[str, dict, dict]]:
    exe = {p.get("pid"): p.get("exe") for p in h.get("processes") or []}
    for c in h.get("connections") or []:
        if c.get("listening"):
            continue
        ev = {"Image": exe.get(c.get("pid")), "DestinationIp": c.get("remote_address"),
              "DestinationPort": c.get("remote_port"), "SourceIp": c.get("local_address"), "SourcePort": c.get("local_port")}
        text = f"{c.get('protocol')} {c.get('local_address')}:{c.get('local_port')} -> {c.get('remote_address')}:{c.get('remote_port')}" + \
            (f" ({ev['Image']})" if ev["Image"] else "")
        yield "connections (live)", ev, {"time": None, "user": None, "text": text, "_doc": c.get("_doc")}


# ---------------------------------------------------------------------------
# Running the rules

def _kind(rule) -> Optional[str]:
    if rule.product not in (None, "linux"):
        return None
    if rule.category == "process_creation":
        return "process"
    if rule.category == "file_event":
        return "file"
    if rule.category == "network_connection":
        return "connection"
    if rule.category is None and rule.service == "auditd":
        return "auditd"
    if rule.category is None and (rule.service is None or rule.service in SERVICE_APPS or rule.service in SERVICE_FILES):
        return "log"
    return None


def _fits(rule, provided: Optional[set]) -> bool:
    return provided is None or rule.fields <= provided


def run(con, comp: str, h: dict) -> dict:
    rules, unsupported = SR.compiled()
    by_kind: dict = {}
    for r in rules:
        by_kind.setdefault(_kind(r), []).append(r)
    hits: dict = {}            # (rule id, source, text) -> hit
    per_rule: dict = {}        # rule id -> hits kept
    counts: dict = {}          # source -> events
    applied: dict = {}         # rule id -> sources it ran on

    def apply(source: str, rs: list, events, provided: Optional[set]):
        usable = [r for r in rs if _fits(r, provided)]
        for r in usable:
            applied.setdefault(r.id, set()).add(source)
        for _src, ev, show in events:
            counts[_src] = counts.get(_src, 0) + 1
            text = show.get("_text") or ev.get("CommandLine") or ""
            for r in usable:
                if r.matches(ev, text):
                    key = (r.id, _src, show.get("text"))
                    hit = hits.get(key)
                    if hit:
                        hit["count"] += show.get("count", 1)
                        continue
                    if per_rule.get(r.id, 0) >= HITS_PER_RULE:
                        continue
                    per_rule[r.id] = per_rule.get(r.id, 0) + 1
                    hits[key] = {"rule": r.id, "source": _src, "time": show.get("time"), "user": show.get("user"),
                                 "text": (show.get("text") or "")[:TEXT_CHARS], "count": show.get("count", 1),
                                 "_doc": show.get("_doc"), **({"times": show["times"]} if show.get("times") else {})}

    proc_rules = by_kind.get("process", [])
    for source, provided in PROCESS_FIELDS.items():
        apply(source, proc_rules, (e for e in process_events(con, comp, h) if e[0] == source), provided)
    apply("auditd", by_kind.get("auditd", []), audit_events(con, comp, by_kind.get("auditd", [])), None)
    log_rules = by_kind.get("log", [])
    # a log rule runs on its service's lines; sudo's own fields only on sudo's
    for r in log_rules:
        provided = SUDO_FIELDS if r.service == "sudo" else set()
        if _fits(r, provided):
            applied.setdefault(r.id, set()).add("logs")
            if r.service is None:
                applied[r.id].add("shell history (as a log)")
    log_ok = [r for r in log_rules if _fits(r, SUDO_FIELDS if r.service == "sudo" else set())]
    for _src, ev, show in log_events(con, comp, h, log_ok):
        counts[_src] = counts.get(_src, 0) + 1
        for r in log_ok:
            if ev.get("_history") and r.service is not None:
                continue
            if not ev.get("_history") and not _in_service(r.service, ev.get("_app"), ev.get("_path")):
                continue
            if r.matches(ev, show["_text"]):
                key = (r.id, _src, show.get("text"))
                if key in hits:
                    hits[key]["count"] += show.get("count", 1)
                elif per_rule.get(r.id, 0) < HITS_PER_RULE:
                    per_rule[r.id] = per_rule.get(r.id, 0) + 1
                    hits[key] = {"rule": r.id, "source": _src, "time": show.get("time"), "user": show.get("user"),
                                 "text": (show.get("text") or "")[:TEXT_CHARS], "count": show.get("count", 1), "_doc": show.get("_doc")}
    apply("files (bodyfile)", by_kind.get("file", []), file_events(con, comp, [r for r in by_kind.get("file", []) if _fits(r, FILE_FIELDS)]), FILE_FIELDS)
    apply("connections (live)", by_kind.get("connection", []), connection_events(h), CONNECTION_FIELDS)

    hit_rules = {k[0] for k in hits}
    by_id = {r.id: r for r in rules}
    meta = {}
    for rid in hit_rules:
        r = by_id[rid]
        # the rule's text in the summary: the page shows it with no network (the link to GitHub is beside it)
        meta[rid] = {"title": r.title, "level": r.level, "status": r.status, "path": r.path, "url": SR.rule_url(r.path),
                     "text": SR.rule_text(rid),
                     "description": r.meta.get("description"), "author": r.meta.get("author"),
                     "tags": [t for t in (r.meta.get("tags") or []) if str(t).startswith("attack.")],
                     "falsepositives": r.meta.get("falsepositives") or [], "references": (r.meta.get("references") or [])[:3]}
    not_run = [{"id": r.id, "title": r.title, "level": r.level, "path": r.path,
                "why": _why_not(r)} for r in rules if r.id not in applied]
    rows = sorted(hits.values(), key=lambda x: (LEVELS.index(meta[x["rule"]]["level"]) if meta[x["rule"]]["level"] in LEVELS else 9,
                                                meta[x["rule"]]["title"], x["source"], x["time"] or ""))
    summary = {lv: len({x["rule"] for x in rows if meta[x["rule"]]["level"] == lv}) for lv in LEVELS}
    return {"hits": rows, "rules": meta, "events": counts, "not_run": not_run, "unsupported": unsupported,
            "ran": len(applied), "total": len(rules) + len(unsupported), "summary": summary}


def _why_not(rule) -> str:
    kind = _kind(rule)
    if kind is None:
        return f"no data of its kind here ({rule.category or rule.service or rule.product})"
    if kind == "process":
        best = min(PROCESS_FIELDS.values(), key=lambda p: len(rule.fields - p))
        return "needs " + ", ".join(sorted(rule.fields - best)) + ", which no process data here has"
    provided = {"file": FILE_FIELDS, "connection": CONNECTION_FIELDS, "log": SUDO_FIELDS}.get(kind, set())
    missing = sorted(rule.fields - provided)
    return "needs " + ", ".join(missing) if missing else "no data of its kind here"


__all__ = ["audit_event", "command_events", "run", "split_commands"]
