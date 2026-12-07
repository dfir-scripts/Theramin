#!/usr/bin/env python3
"""The GTFOBins catalogue (gtfobins.github.io, GPL-3.0): Unix programs that can be used to get a shell, run commands,
read or write files, or keep raised privileges when they run SUID, through sudo, or with file capabilities. Kept in
reference/gtfobins/ (gtfobins.json: the site's api.json as fetched; SOURCE.json: where from, when, its SHA-256 and
the GTFOBins project's commit then), so it works with no network.

Used by the case summary's GTFOBins page for Linux hosts (case_report/gtfobins.py).

- functions(name, context): what a program can do in a context (suid, sudo, capabilities, unprivileged), the
  catalogue's "inherit" followed (less inherits vi's functions: its "v" opens vi).
- command_match(command): does a command line look like one of the catalogue's examples of a shell, reverse or bind
  shell, command, library load or privilege escalation? Each example is reduced to its words (placeholders such as
  attacker.com, 12345 and /path/to/... dropped, every shell's name read as one word), and a command matches when it
  runs the program and holds every word of one example. An example whose only word is a shell (sudo /bin/sh, env
  /bin/sh) never matches: running a shell is no sign by itself. A few common forms the catalogue writes differently
  or not at all are theramin's own patterns (OWN_PATTERNS) and are named as such.
- sudo_commands(rule, aliases): the programs a sudoers rule lets run.

Refresh: scripts/update_gtfobins.sh [FILE] (fetches https://gtfobins.github.io/api.json, or reads FILE), then
reinstall the package. Standard library only (the summary's kept parts are keyed on the code it imports).
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import json
import re
import shlex
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOGUE_DIR = HERE / "reference" / "gtfobins"
CATALOGUE = CATALOGUE_DIR / "gtfobins.json"
SOURCE = CATALOGUE_DIR / "SOURCE.json"
URL = "https://gtfobins.github.io/api.json"
COMMIT_URL = "https://api.github.com/repos/GTFOBins/GTFOBins.github.io/commits/master"
PAGE = "https://gtfobins.github.io/gtfobins/{}/"

# the functions a command line is matched against: the ones that give a shell or run code; file-read, file-write,
# download and upload are what these programs are for (cat reads files, curl downloads)
COMMAND_FUNCTIONS = ("shell", "reverse-shell", "bind-shell", "command", "library-load", "privilege-escalation")
# what makes a program worth a look when it is SUID, allowed by sudo, or given capabilities
RAISING_FUNCTIONS = ("shell", "command", "reverse-shell", "bind-shell", "library-load", "privilege-escalation",
                     "file-write", "file-read", "inherit")
# programs that run the next one: a command line's programs are read past them (sudo vim ...)
WRAPPERS = {"sudo", "doas", "nohup", "exec", "time", "timeout", "nice", "ionice", "stdbuf", "command", "env", "setsid",
            "chroot", "xargs"}

_SHELL = r"(?:/usr)?(?:/bin/)?(?:ba|da|z|k|a|c|tc|fi)?sh(?![\w.-])"
_SHELL_WORD = re.compile(r"(?<![\w/.-])" + _SHELL)
_HOST = re.compile(r"attacker\.com|\b\d{1,3}(?:\.\d{1,3}){3}\b")
_PATH = re.compile(r"/path/to/[\w./-]*")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|/[A-Za-z][A-Za-z0-9_/]*")
_FILLER = {"HOST", "PATH", "DATA", "/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty"}

# theramin's own patterns, beside the catalogue's examples: the usual forms of a reverse shell or a shell given a
# terminal, which GTFOBins writes another way (bash -c 'exec bash -i &>/dev/tcp/...') or not at all (pty.spawn)
_NET = r"\b(?:nc|ncat|netcat|nc\.traditional|nc\.openbsd|telnet|openssl|socat)\b"
OWN_PATTERNS = (
    ("reverse-shell", "a shell's input or output joined to /dev/tcp or /dev/udp", re.compile(r"[<>&]\s*/dev/(?:tcp|udp)/")),
    ("shell", "Python's pty.spawn (a shell given a terminal)", re.compile(r"\bpty\.spawn\s*\(")),
    ("reverse-shell", "nc, ncat or netcat running a shell (-e, -c)",
     re.compile(r"\b(?:nc|ncat|netcat)(?:\.\w+)?\b[^|;&]*\s-[ec]\s*['\"]?" + _SHELL)),
    ("reverse-shell", "a named pipe between a network tool and a shell",
     re.compile(r"\bmkfifo\b.*(?:" + _NET + r".*\|\s*" + _SHELL + r"|\|\s*" + _SHELL + r".*\|\s*" + _NET + ")")),
    ("reverse-shell", "a script opening a socket and giving it to a shell or a process",
     re.compile(r"socket.*connect.*(?:dup2|subprocess|exec|spawn|popen)", re.I)),
    ("shell", "find -exec running a shell", re.compile(r"\bfind\b.*\s-exec\s+" + _SHELL)),
    # the catalogue's Python example is os.execl; os.system, subprocess and Perl's or Ruby's system/exec are as usual
    ("shell", "an interpreter's one-line program running a shell (system, exec, subprocess, spawn)",
     re.compile(r"\b(?:python[\d.]*|perl|ruby|php|node|lua[\d.]*)\s+(?:-\w+\s+)*-[ceEr]\b.*\b(?:system|exec\w*|popen|spawn\w*|call|"
                r"run|Popen)\b\s*\(?\s*\[?\s*['\"]" + _SHELL)),
    ("shell", "script -c running a shell (a terminal for it)", re.compile(r"\bscript\b.*\s-\w*c\w*\s+['\"]?" + _SHELL)),
)


@functools.lru_cache(maxsize=1)
def load() -> dict:
    """The catalogue: {"functions": {...}, "contexts": {...}, "executables": {name: entry}} (empty when missing)."""
    try:
        data = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"functions": {}, "contexts": {}, "executables": {}}
    if not isinstance(data, dict) or not isinstance(data.get("executables"), dict):
        return {"functions": {}, "contexts": {}, "executables": {}}
    return data


def source() -> dict:
    """Where the catalogue came from (SOURCE.json), {} when unknown."""
    try:
        return json.loads(SOURCE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _executables() -> dict:
    return load()["executables"]


def canonical(name: str):
    """The catalogue's name for a program (a path, an alias, a version suffix: /usr/bin/python3.11 -> python), or None."""
    ex = _executables()
    n = (name or "").rsplit("/", 1)[-1]
    for cand in (n, re.sub(r"[\d.]+$", "", n), re.sub(r"-[\d.]+$", "", n)):
        if cand in ex:
            alias = ex[cand].get("alias")
            return alias if alias in ex else cand
    return None


def page(name: str) -> str:
    return PAGE.format(name)


def _items(name: str, function: str) -> list:
    return ((_executables().get(name) or {}).get("functions") or {}).get(function) or []


@functools.lru_cache(maxsize=4096)
def functions(name: str, context: str) -> tuple:
    """((function, via), ...): what the program can do in the context; via is the program it inherits it from, or None."""
    out: list = []

    def walk(n: str, via, seen: tuple):
        for f, items in ((_executables().get(n) or {}).get("functions") or {}).items():
            for it in items:
                if context not in (it.get("contexts") or {}):
                    continue
                if f == "inherit":
                    src = it.get("from")
                    if src in _executables() and src not in seen:
                        walk(src, via or src, seen + (src,))
                elif (f, via) not in out:
                    out.append((f, via))
    if name in _executables():
        walk(name, None, (name,))
    return tuple(out)


def capability_functions(name: str) -> dict:
    """{function: [capabilities it needs, upper case]} for the catalogue's capabilities context."""
    out: dict = {}
    for f, items in ((_executables().get(name) or {}).get("functions") or {}).items():
        for it in items:
            c = (it.get("contexts") or {}).get("capabilities")
            if "capabilities" in (it.get("contexts") or {}):
                caps = [x.upper() for x in ((c or {}).get("list") or [])]
                out.setdefault(f, [])
                out[f] += [x for x in caps if x not in out[f]]
    return out


def entry(name: str, context: str | None = None, shown: tuple | None = None) -> dict:
    """The program's catalogue entry as the page shows it with no network: its comment, and per function (label,
    description) each example that works in the context (its context's own code where it has one), what an example
    needs beside it (a listener, a sender), and the examples it inherits (less -> vi), named so. shown: the functions to
    keep (all when None)."""
    meta = load().get("functions") or {}
    out = {"program": name, "comment": (_executables().get(name) or {}).get("comment"), "context": context,
           "functions": [], "page": page(name)}
    seen: set = set()

    def walk(n: str, via, chain: tuple):
        for f, items in ((_executables().get(n) or {}).get("functions") or {}).items():
            for it in items:
                ctx = it.get("contexts") or {}
                if context and context not in ctx:
                    continue
                if f == "inherit":
                    src = it.get("from")
                    if src in _executables() and src not in chain:
                        walk(src, via or src, chain + (src,))
                    continue
                if shown and f not in shown:
                    continue
                c = ctx.get(context) if context else None
                code = (c or {}).get("code") if isinstance(c, dict) and c.get("code") else it.get("code")
                key = (f, code)
                if not code or key in seen:
                    continue
                seen.add(key)
                ex = {"code": code, "via": via, "comment": it.get("comment")}
                for extra in ("listener", "sender", "receiver", "connector"):
                    v = it.get(extra)
                    if isinstance(v, dict) and v.get("code"):
                        ex[extra] = v["code"]
                    elif isinstance(v, str):
                        ex[extra] = v
                if isinstance(c, dict) and c.get("list"):
                    ex["capabilities"] = [x.upper() for x in c["list"]]
                fn = next((x for x in out["functions"] if x["function"] == f), None)
                if fn is None:
                    fn = {"function": f, "label": (meta.get(f) or {}).get("label") or f,
                          "description": (meta.get(f) or {}).get("description"), "examples": []}
                    out["functions"].append(fn)
                fn["examples"].append(ex)
    walk(name, None, (name,))
    order = list(meta)
    out["functions"].sort(key=lambda x: order.index(x["function"]) if x["function"] in order else 99)
    return out


def mitre(function_names) -> list:
    meta = load().get("functions") or {}
    out: list = []
    for f in function_names:
        for m in (meta.get(f) or {}).get("mitre") or []:
            if m not in out:
                out.append(m)
    return out


def function_label(f: str) -> str:
    return ((load().get("functions") or {}).get(f) or {}).get("label") or f


# ---------------------------------------------------------------------------
# Command lines

def _normal(s: str) -> str:
    s = _HOST.sub(" HOST ", s)
    s = _PATH.sub(" PATH ", s)
    return _SHELL_WORD.sub(" SHELL ", s)


def _words(s: str) -> frozenset:
    return frozenset(w for w in _WORD.findall(_normal(s)) if w not in _FILLER)


def _tokens(s: str) -> list:
    try:
        return shlex.split(s)
    except ValueError:
        return s.split()


def _after(code: str, name: str):
    """The text after each place the example runs the program (its own name, alone or at the end of a path)."""
    pat = re.compile(r"(?<![\w.-])(?:/[\w./-]*/)?" + re.escape(name) + r"(?![\w.-])")
    for line in code.splitlines():
        for m in pat.finditer(line):
            yield line[m.end():]


def _own_examples(name: str) -> list:
    out = []
    for f in COMMAND_FUNCTIONS:
        for it in _items(name, f):
            codes = [it.get("code") or ""] + [c.get("code") for c in (it.get("contexts") or {}).values()
                                              if isinstance(c, dict) and c.get("code")]
            for code in codes:
                for rest in _after(code, name):
                    ws = _words(rest)
                    # a shell's name alone is no sign (sudo /bin/sh); nor are one-letter options alone (bash -p)
                    if (ws - {"SHELL"}) and ("SHELL" in ws or any(len(w) > 1 for w in ws)):
                        out.append((f, ws, (it.get("code") or code).strip()))
    return out


@functools.lru_cache(maxsize=1)
def examples() -> dict:
    """{program: [(function, words, example code)]}, inherited examples included."""
    done: dict = {}

    def get(name: str, seen: tuple) -> list:
        if name in done:
            return done[name]
        got = list(_own_examples(name))
        for it in _items(name, "inherit"):
            src = it.get("from")
            if src in _executables() and src not in seen:
                got += get(src, seen + (src,))
        done[name] = got
        return got
    for n in _executables():
        get(n, (n,))
    return done


def _programs(command: str):
    """(program, words of what follows it) for the program a command runs, and each one a wrapper runs (sudo vim)."""
    t = _tokens(command)
    while t:
        while t and (re.match(r"^\w+=", t[0]) or re.fullmatch(r"\d+", t[0])):
            t = t[1:]
        if not t:
            return
        base = t[0].rsplit("/", 1)[-1]
        name = canonical(base) or base
        yield name, _words(" ".join(t[1:]))
        if base not in WRAPPERS:
            return
        t = t[1:]
        while t and t[0].startswith("-"):
            t = t[1:]


def command_match(command: str):
    """{"program", "function", "by": "gtfobins" | "theramin", "example" (the catalogue's) or "pattern" (theramin's)}
    for the first match, or None."""
    if not command:
        return None
    for f, why, rx in OWN_PATTERNS:
        if rx.search(command):
            prog = next((p for p, _ in _programs(command)), None)
            return {"program": prog, "function": f, "by": "theramin", "pattern": why}
    ex = examples()
    for prog, have in _programs(command):
        for f, ws, code in ex.get(prog, ()):
            if ws <= have:
                return {"program": prog, "function": f, "by": "gtfobins", "example": code}
    return None


# ---------------------------------------------------------------------------
# sudoers

_ALIAS_LINE = re.compile(r"^(Cmnd_Alias|Cmd_Alias)\s+(.*)$")
_TAG = re.compile(r"^(?:NO)?(?:PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW|INTERCEPT|NOEXEC|NOSETENV|NOLOG_INPUT|"
                  r"NOLOG_OUTPUT|NOMAIL|NOFOLLOW|NOINTERCEPT)\s*:\s*")


def command_aliases(rules) -> dict:
    """{alias name: [commands]} from the Cmnd_Alias lines among the rules."""
    out: dict = {}
    for r in rules:
        m = _ALIAS_LINE.match((r or "").strip())
        if not m:
            continue
        for part in m.group(2).split(":"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = [c.strip() for c in v.split(",") if c.strip()]
    return out


def sudo_commands(rule: str, aliases: dict | None = None) -> list:
    """[{"command", "program", "nopasswd", "runas"}] a user rule lets run (sudoers(5): user host = (runas) TAG: cmd, ...);
    [] for a Cmnd_Alias, Defaults or #include line. ALL is listed as itself (program None)."""
    aliases = aliases or {}
    s = (rule or "").strip()
    if not s or s.startswith(("#", "Defaults")) or re.match(r"^(User|Runas|Host|Cmnd|Cmd)_Alias\b", s) or "=" not in s:
        return []
    out = []
    for spec in re.split(r"\s:\s", s.split("=", 1)[1]):   # host = cmds : host2 = cmds
        spec = spec.split("=", 1)[1] if re.match(r"^\s*[\w.,!-]+\s*=", spec) else spec
        runas, nopasswd = None, False
        for part in spec.split(","):
            c = part.strip()
            m = re.match(r"^\(([^)]*)\)\s*", c)
            if m:
                runas, c = m.group(1).strip(), c[m.end():]
            while (m := _TAG.match(c)):
                nopasswd = nopasswd or m.group(0).upper().startswith("NOPASSWD")
                c = c[m.end():]
            if not c or c.startswith("!"):
                continue
            for cmd in aliases.get(c, [c]):
                if cmd.startswith("!"):
                    continue
                first = cmd.split()[0] if cmd.split() else cmd
                out.append({"command": cmd, "program": None if first == "ALL" else canonical(first),
                            "nopasswd": nopasswd, "runas": runas})
    return out


# ---------------------------------------------------------------------------
# Refreshing the catalogue (scripts/update_gtfobins.sh)

def _validate(raw: bytes) -> dict:
    data = json.loads(raw.decode("utf-8"))
    ex = data.get("executables") if isinstance(data, dict) else None
    if not isinstance(ex, dict) or len(ex) < 100:
        raise ValueError(f"not the GTFOBins catalogue: {type(data).__name__}, {len(ex) if isinstance(ex, dict) else 'no'} executables")
    for name, e in ex.items():
        if not re.fullmatch(r"[\w.+-]+", name) or not isinstance(e, dict) or not (e.get("functions") or e.get("alias")):
            raise ValueError(f"an entry that isn't a program: {name!r}")
    return data


def update(raw: bytes, origin: str, commit: str | None) -> dict:
    data = _validate(raw)
    CATALOGUE_DIR.mkdir(parents=True, exist_ok=True)
    CATALOGUE.write_bytes(raw)
    meta = {"url": origin, "fetched": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sha256": hashlib.sha256(raw).hexdigest(), "entries": len(data["executables"]), "gtfobins_commit": commit,
            "licence": "GPL-3.0 (https://github.com/GTFOBins/GTFOBins.github.io/blob/master/LICENSE)"}
    SOURCE.write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    for f in (load, functions, examples):
        f.cache_clear()
    return meta


def _fetch(url: str, accept: str = "*/*") -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "theramin-gtfobins-update", "Accept": accept})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Refresh the GTFOBins catalogue in reference/gtfobins/.")
    ap.add_argument("file", nargs="?", help="an api.json already downloaded (default: fetch " + URL + ")")
    args = ap.parse_args(argv)
    commit = None
    if args.file:
        raw, origin = Path(args.file).read_bytes(), args.file
    else:
        raw, origin = _fetch(URL), URL
        try:
            commit = json.loads(_fetch(COMMIT_URL, "application/vnd.github+json"))["sha"]
        except Exception as exc:  # noqa: BLE001 -- the commit is a note, not needed
            print(f"note: the GTFOBins project's commit wasn't read ({exc})", file=sys.stderr)
    try:
        meta = update(raw, origin, commit)
    except (ValueError, UnicodeDecodeError) as exc:
        print(f"refused, nothing changed: {exc}", file=sys.stderr)
        return 1
    print(f"{CATALOGUE}: {meta['entries']} entries, SHA-256 {meta['sha256']}" +
          (f", GTFOBins commit {commit[:12]}" if commit else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
