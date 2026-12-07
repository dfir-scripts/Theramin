"""The GTFOBins page of a Linux host: what the GTFOBins catalogue (gtfobins_catalogue.py) says about what linux.py
read, matched here (extraction stays in linux.py).

- SUID/SGID files that are a catalogue program able to do something in the suid context: a shell, a command, a
  library load or raised privileges, or reading or writing files with the file's owner's rights. SUID owned by root
  is root's rights; SGID alone is the file's group's (ssh-agent is SGID on CentOS: usual). Programs SUID by design
  (passwd, su, sudo, mount, pkexec) have nothing in that context and aren't listed.
- sudo rules that let someone run a catalogue program with something in the sudo context: whoever may run it as root
  can do that as root. Cmnd_Alias lines are followed; an ALL rule is on the System & accounts page.
- Command lines that look like one of the catalogue's examples of a shell, reverse or bind shell, command, library
  load or privilege escalation, or one of theramin's own patterns (gtfobins_catalogue.OWN_PATTERNS, named as such):
  every distinct shell-history command (read here, across the whole history: the page's list is capped), sudo's
  commands from the auth logs, auditd's USER_CMD and a live collection's processes (as linux.py capped them).

File capabilities aren't collected (no getcap in UAC's output read here), so the catalogue's capabilities context
isn't used. Each row carries the catalogue's entry for its program (entries(): the examples for its context), so the
page shows them with no network; the link to gtfobins.github.io is beside them.
"""
from __future__ import annotations

from theramin_core.core import gtfobins_catalogue as cat

ESCAPE = ("shell", "command", "reverse-shell", "bind-shell", "library-load", "privilege-escalation")
FILES = ("file-read", "file-write")
SHOWN = ESCAPE + FILES
COMMANDS_MAX = 2000
HISTORY_DISTINCT_MAX = 200000


def _functions(program: str, context: str) -> list[str]:
    fs = {f for f, _ in cat.functions(program, context)}
    return [f for f in SHOWN if f in fs]


def _level(fs: list[str]) -> str:
    return "bad" if any(f in ESCAPE for f in fs) else "warn"


def suid_files(rows: list) -> list:
    out = []
    for r in rows:
        prog = cat.canonical(r.get("path") or "")
        if not prog:
            continue
        fs = _functions(prog, "suid")
        if not fs:
            continue
        mode = r.get("mode") or ""
        setuid = len(mode) > 3 and mode[3] in "sS"
        setgid = len(mode) > 6 and mode[6] in "sS"
        rights = "root's" if setuid and r.get("owner") in ("root", "0") else "its owner's" if setuid else "its group's"
        out.append({**{k: r.get(k) for k in ("path", "mode", "owner", "size", "modified", "changed", "born", "usual", "_doc")},
                    "program": prog, "functions": fs, "setuid": setuid, "setgid": setgid, "rights": rights,
                    "mitre": cat.mitre(fs), "page": cat.page(prog),
                    # root's rights: a shell or command is root's; another owner's or a group's are a lesser step
                    "level": _level(fs) if rights == "root's" else "warn" if any(f in ESCAPE for f in fs) else "none"})
    out.sort(key=lambda x: ({"bad": 0, "warn": 1}.get(x["level"], 2), x["path"]))
    return out


def sudo_programs(rules: list) -> list:
    texts = [r.get("rule") or "" for r in rules]
    aliases = cat.command_aliases(texts)
    out = []
    for r in rules:
        rule = r.get("rule") or ""
        who = rule.split()[0] if rule.split() else None
        for c in cat.sudo_commands(rule, aliases):
            if not c["program"]:
                continue
            fs = _functions(c["program"], "sudo")
            if not fs:
                continue
            out.append({"who": who, "runas": c["runas"], "nopasswd": c["nopasswd"], "command": c["command"],
                        "program": c["program"], "functions": fs, "mitre": cat.mitre(fs), "page": cat.page(c["program"]),
                        "level": _level(fs), "rule": rule, "file": r.get("file"), "modified": r.get("modified"),
                        "_doc": r.get("_doc")})
    out.sort(key=lambda x: ({"bad": 0, "warn": 1}.get(x["level"], 2), not x["nopasswd"], x["who"] or "", x["command"]))
    return out


def _match(source: str, command: str, extra: dict) -> dict | None:
    m = cat.command_match(command)
    if not m:
        return None
    prog = m.get("program")
    return {"source": source, "command": command, "program": prog, "function": m["function"], "by": m["by"],
            "example": m.get("example"), "pattern": m.get("pattern"),
            "page": cat.page(prog) if m["by"] == "gtfobins" and prog else None, **extra}


def _history(con, comp: str) -> tuple[list, int]:
    cmd = "json_extract_string(data['command'], '$')"
    rows = con.execute(
        f"select {cmd}, json_extract_string(data['user'], '$'), count(*), "
        "strftime(min(timestamp_utc), '%Y-%m-%dT%H:%M:%SZ'), strftime(max(timestamp_utc), '%Y-%m-%dT%H:%M:%SZ'), min(doc_id) "
        f"from records where computer_name = ? and artifact_type like 'shell_history:%' and {cmd} is not null "
        f"group by 1, 2 limit {HISTORY_DISTINCT_MAX}", [comp]).fetchall()
    out = []
    for command, user, n, first, last, doc in rows:
        m = _match("shell history", command, {"user": user, "count": n, "time": first, "last": last, "_doc": doc})
        if m:
            out.append(m)
    return out, len(rows)


def commands(con, comp: str, h: dict) -> tuple[list, dict]:
    out, n = _history(con, comp)
    checked = {"shell history": n}
    lists = (("sudo (auth log)", h.get("sudo_commands") or [], "command", lambda r: r.get("user")),
             ("auditd USER_CMD", (h.get("audit") or {}).get("commands") or [], "command", lambda r: r.get("by")),
             ("process (live)", h.get("processes") or [], "command", lambda r: r.get("user")))
    for source, rows, key, who in lists:
        seen: dict = {}
        for r in rows:
            c = r.get(key)
            if not c:
                continue
            if c in seen:
                seen[c]["count"] += 1
                t = r.get("time")
                if t and (not seen[c]["time"] or t < seen[c]["time"]):
                    seen[c]["time"] = t
                if t and (not seen[c]["last"] or t > seen[c]["last"]):
                    seen[c]["last"] = t
                continue
            m = _match(source, c, {"user": who(r), "count": 1, "time": r.get("time"), "last": r.get("time"),
                                   "_doc": r.get("_doc")})
            seen[c] = m or {"count": 1, "time": None, "last": None}
            if m:
                out.append(m)
        checked[source] = len(seen)
    out.sort(key=lambda x: (x["time"] or "", x["command"]), reverse=True)
    return out[:COMMANDS_MAX], checked


def entries(suid: list, sudo: list, cmds: list) -> dict:
    """The catalogue's entry for each program and context a row shows, kept in the summary so the page reads it with no
    network (an air-gapped machine): {key: entry}; each row's "entry" is its key. Only the functions the row is about."""
    out: dict = {}

    def add(row: dict, program: str, context, shown) -> None:
        key = f"{program}|{context or ''}|{','.join(shown)}"
        if key not in out:
            out[key] = cat.entry(program, context, tuple(shown))
        row["entry"] = key
    for r in suid:
        add(r, r["program"], "suid", r["functions"])
    for r in sudo:
        add(r, r["program"], "sudo", r["functions"])
    for r in cmds:
        if r["by"] == "gtfobins" and r.get("program"):
            add(r, r["program"], None, [r["function"]])
    return out


def read_gtfobins(con, comp: str, h: dict) -> dict:
    """A Linux host's GTFOBins page data, from linux.py's reading of it (h) and its shell history."""
    cmds, checked = commands(con, comp, h)
    suid = suid_files(h.get("suid") or [])
    sudo = sudo_programs(h.get("sudo_rules") or [])
    return {"suid": suid, "sudo": sudo, "commands": cmds, "checked": checked, "entries": entries(suid, sudo, cmds),
            "summary": {"suid_root": sum(1 for s in suid if s["level"] == "bad"), "suid": len(suid),
                        "sudo": len(sudo), "sudo_nopasswd": sum(1 for s in sudo if s["nopasswd"]), "commands": len(cmds)}}


__all__ = ["commands", "read_gtfobins", "sudo_programs", "suid_files"]
