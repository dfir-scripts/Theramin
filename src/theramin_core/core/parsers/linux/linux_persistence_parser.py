#!/usr/bin/env python3
"""
linux_persistence_parser.py: what starts by itself on a Linux system, from a UAC collection.

- cron (crontab(5)): /etc/crontab, /etc/cron.d/*, /etc/anacrontab and the users' crontabs (/var/spool/cron/crontabs/*
  on Debian/Ubuntu, /var/spool/cron/* on Red Hat): each job (schedule, user, command); the scripts in
  /etc/cron.{hourly,daily,weekly,monthly}; at jobs (/var/spool/cron/atjobs, /var/spool/at).
- systemd (systemd.unit(5), systemd.service(5), systemd.timer(5)): every unit file in /etc/systemd/system (the
  admin's), /usr/lib and /lib/systemd/system (packages'), /etc/systemd/user and ~/.config/systemd/user: its commands
  (ExecStart and the other Exec* lines), User, Description, what it is wanted by, a timer's schedule; enabled or not
  from live_response's `systemctl list-unit-files`, else from the *.wants links in the bodyfile.
- Start-up files: /etc/rc.local, /etc/ld.so.preload (a library loaded into every program), /etc/environment,
  /etc/profile, /etc/profile.d/*, /etc/bash.bashrc, /etc/update-motd.d/* (run at each SSH login), udev rules
  (RUN+=), XDG autostart entries (Exec=), modules loaded at boot, init.d scripts, and the users' .bashrc, .profile,
  .bash_profile, .bash_login, .zshrc, .zprofile, .bash_logout: each file with its non-comment lines (the first 200).
- SSH keys allowed in (sshd(8) AUTHORIZED_KEYS FILE FORMAT): each key of each authorized_keys file: its type, the
  SHA256 fingerprint ssh-keygen -l prints (checked against it), comment and options (command=, from=).
Each record's time is its file's modified time ("File Modified", kept by UAC's copy); a unit or job has no other.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from pathlib import Path
from typing import Iterator, Optional

from theramin_core.core.parsers.linux.common import (homes, is_offline, mount_point, mtime, read_text, record,
                                                      system_path, system_root, write)

SOURCE_TOOL = "linux_persistence_parser.py"
MAX_LINES = 200
UNIT_TYPES = (".service", ".timer", ".socket", ".path", ".mount", ".target", ".automount")
EXEC_KEYS = ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost", "ExecReload", "ExecCondition")
_CRON_SPECIAL = re.compile(r"^@(reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)\s+(.*)$")
_KEY_TYPES = re.compile(r"^(ssh-(rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$")


def _rec(uac_root, at, data, computer_name, path, summary, user=None):
    sp = system_path(uac_root, path)
    when = mtime(path)
    return record(SOURCE_TOOL, f"linux_persistence:{at}", {**data, "file": sp, "file_modified": when}, computer_name,
                  sp, when, "File Modified", user=user, ecs={"user.name": user}, summary=summary)


def _lines(text: str) -> list[str]:
    return [l for l in (x.strip() for x in text.splitlines()) if l and not l.startswith("#")]


# --- cron -------------------------------------------------------------------------------------------------------
def cron_lines(text: str, system: bool) -> Iterator[tuple[int, dict]]:
    """A crontab's jobs: system crontabs (/etc/crontab, /etc/cron.d) have a user field after the schedule."""
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue  # a comment, or a variable (SHELL=, PATH=, MAILTO=)
        m = _CRON_SPECIAL.match(line)
        if m:
            schedule, rest = "@" + m[1], m[2]
        else:
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            schedule, rest = " ".join(parts[:5]), parts[5]
        user = None
        if system:
            bits = rest.split(None, 1)
            user, rest = (bits[0], bits[1]) if len(bits) == 2 else (None, rest)
        yield n, {"schedule": schedule, "run_as": user, "command": rest, "line": n}


def cron(uac_root: Path, computer_name) -> Iterator[dict]:
    root = system_root(uac_root)
    system_tabs = [root / "etc" / "crontab"] + sorted((root / "etc" / "cron.d").glob("*"))
    for p in system_tabs:
        if p.is_file():
            for _, job in cron_lines(read_text(p), system=True):
                yield _rec(uac_root, "cron_job", job, computer_name, p,
                           f"cron {job['schedule']} as {job['run_as']}: {job['command']}", user=job["run_as"])
    for d in (root / "var" / "spool" / "cron" / "crontabs", root / "var" / "spool" / "cron"):
        for p in sorted(d.glob("*")) if d.is_dir() else []:
            if p.is_file():
                for _, job in cron_lines(read_text(p), system=False):
                    job["run_as"] = p.name
                    yield _rec(uac_root, "cron_job", job, computer_name, p,
                               f"cron {job['schedule']} as {p.name}: {job['command']}", user=p.name)
    p = root / "etc" / "anacrontab"
    if p.is_file():
        for n, line in enumerate(read_text(p).splitlines(), 1):
            f = line.split(None, 3)
            if len(f) == 4 and not line.lstrip().startswith("#") and "=" not in f[0]:
                yield _rec(uac_root, "anacron_job", {"period": f[0], "delay": f[1], "job": f[2], "command": f[3],
                                                     "line": n}, computer_name, p, f"anacron every {f[0]}: {f[3]}")
    for period in ("hourly", "daily", "weekly", "monthly", "yearly"):
        for p in sorted((root / "etc" / f"cron.{period}").glob("*")):
            if p.is_file() and p.name != ".placeholder":
                yield _rec(uac_root, "cron_script", {"period": period, "script": system_path(uac_root, p),
                                                     "lines": _lines(read_text(p))[:MAX_LINES]},
                           computer_name, p, f"cron.{period}: {system_path(uac_root, p)}")
    for d in (root / "var" / "spool" / "cron" / "atjobs", root / "var" / "spool" / "at"):
        for p in sorted(d.glob("*")) if d.is_dir() else []:
            if p.is_file() and not p.name.startswith("."):
                yield _rec(uac_root, "at_job", {"job": p.name, "lines": _lines(read_text(p))[-20:]}, computer_name, p,
                           f"at job {p.name}")


# --- systemd ----------------------------------------------------------------------------------------------------
def unit_states(uac_root: Path) -> dict[str, str]:
    """unit -> state (enabled, disabled, static, masked ...) from systemctl list-unit-files, as UAC ran it."""
    out = {}
    p = Path(uac_root) / "live_response" / "system" / "systemctl_list-unit-files.txt"
    if p.is_file():
        for line in read_text(p).splitlines()[1:]:
            f = line.split()
            if len(f) >= 2 and "." in f[0]:
                out[f[0]] = f[1]
    return out


def wanted_links(uac_root: Path) -> dict[str, list[str]]:
    """unit -> the *.wants / *.requires folders holding a link to it, from the bodyfile (the links themselves point
    to absolute paths, which a safe extraction doesn't make)."""
    out: dict[str, list[str]] = {}
    body = Path(uac_root) / "bodyfile" / "bodyfile.txt"
    if not body.is_file():
        return out
    mp = mount_point(uac_root)  # an offline collection's bodyfile has the mount point in front of each path
    rx = re.compile(r"^0\|" + (re.escape(mp) if is_offline(mp) else "")
                    + r"(/(?:etc|usr/lib|lib)/systemd/(?:system|user)/[^|/]+\.(?:wants|requires)/([^|/]+)) -> ")
    with open(body, encoding="utf-8", errors="replace") as f:
        for line in f:
            if "/systemd/" in line and (".wants/" in line or ".requires/" in line):
                m = rx.match(line)
                if m:
                    out.setdefault(m[2], []).append(m[1].rsplit("/", 2)[-2])
    return out


def parse_unit(text: str) -> dict:
    d: dict = {"exec": []}
    section = None
    for raw in text.replace("\\\n", " ").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("["):
            section = line.strip("[]")
            continue
        if "=" not in line:
            continue
        k, v = (x.strip() for x in line.split("=", 1))
        if k in EXEC_KEYS:
            d["exec"].append(f"{k}={v}")
        elif k in ("Description", "User", "Group", "Type", "WorkingDirectory", "OnCalendar", "OnBootSec",
                   "OnUnitActiveSec", "ListenStream", "PathChanged", "PathModified", "Unit"):
            d[k.lower()] = v
        elif k in ("WantedBy", "RequiredBy", "Alias") and section == "Install":
            d.setdefault(k.lower(), []).extend(v.split())
    return d


def systemd(uac_root: Path, computer_name) -> Iterator[dict]:
    root = system_root(uac_root)
    states, wants = unit_states(uac_root), wanted_links(uac_root)
    places = [(root / "etc" / "systemd" / "system", "admin (/etc)", None), (root / "etc" / "systemd" / "user", "admin, user units", None),
              (root / "usr" / "lib" / "systemd" / "system", "package (/usr/lib)", None),
              (root / "lib" / "systemd" / "system", "package (/lib)", None)]
    places += [(home / ".config" / "systemd" / "user", "user", user) for user, home in homes(uac_root)]
    seen, copies = set(), set()
    for folder, where, user in places:
        if not folder.is_dir() or folder.resolve() in seen:
            continue
        seen.add(folder.resolve())
        for p in sorted(folder.rglob("*")):
            if not p.is_file() or p.is_symlink() or not (p.name.endswith(UNIT_TYPES) or p.suffix == ".conf"):
                continue
            text = read_text(p)
            if where.startswith("package"):  # /lib is a link to /usr/lib (merged /usr): UAC copies both paths
                key = (str(p.relative_to(folder)), hashlib.sha1(text.encode("utf-8", "replace")).hexdigest())
                if key in copies:
                    continue
                copies.add(key)
            u = parse_unit(text)
            name = p.name if p.suffix != ".conf" else p.parent.name.removesuffix(".d")  # a drop-in: its unit's
            state = states.get(name) or ("enabled" if name in wants else None)
            u.update({"unit": name, "location": where, "drop_in": p.suffix == ".conf", "state": state,
                      "wanted_by_links": sorted(set(wants.get(name, [])))})
            cmd = "; ".join(e.split("=", 1)[1] for e in u["exec"] if e.startswith("ExecStart="))
            yield _rec(uac_root, "systemd_unit", u, computer_name, p,
                       f"{name} [{state or '?'}] {where}" + (f": {cmd}" if cmd else "")
                       + (f" (as {u['user']})" if u.get("user") else ""), user=user or u.get("user"))


# --- start-up files ---------------------------------------------------------------------------------------------
def startup_files(uac_root: Path, computer_name) -> Iterator[dict]:
    root = system_root(uac_root)
    globs = [("rc_local", "etc/rc.local"), ("ld_preload", "etc/ld.so.preload"), ("environment", "etc/environment"),
             ("profile", "etc/profile"), ("profile", "etc/profile.d/*"), ("profile", "etc/bash.bashrc"),
             ("profile", "etc/zsh/zshrc"), ("motd_script", "etc/update-motd.d/*"), ("udev_rule", "etc/udev/rules.d/*"),
             ("autostart", "etc/xdg/autostart/*.desktop"), ("kernel_module", "etc/modules"),
             ("kernel_module", "etc/modules-load.d/*"), ("init_script", "etc/init.d/*")]
    for kind, pattern in globs:
        for p in sorted(root.glob(pattern)):
            if p.is_file():
                lines = _lines(read_text(p))
                extra = {}
                if kind == "udev_rule":
                    extra["runs"] = [l for l in lines if "RUN" in l and "+=" in l or "RUN=" in l]
                if kind == "autostart":
                    extra["exec"] = [l.split("=", 1)[1] for l in lines if l.startswith("Exec=")]
                note = " (a library loaded into every program)" if kind == "ld_preload" and lines else ""
                yield _rec(uac_root, kind, {"lines": lines[:MAX_LINES], "line_count": len(lines), **extra},
                           computer_name, p, f"{kind.replace('_', ' ')}: {system_path(uac_root, p)}{note}"
                           + (f": {'; '.join(extra.get('exec') or extra.get('runs') or [])}"[:300]
                              if extra.get("exec") or extra.get("runs") else ""))
    for user, home in homes(uac_root):
        for name in (".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc", ".zprofile",
                     ".zlogin", ".config/autostart"):
            for p in ([home / name] if not name.endswith("autostart") else sorted((home / name).glob("*.desktop"))):
                if p.is_file():
                    lines = _lines(read_text(p))
                    kind = "autostart" if p.suffix == ".desktop" else "user_profile"
                    yield _rec(uac_root, kind, {"lines": lines[:MAX_LINES], "line_count": len(lines), "owner": user},
                               computer_name, p, f"{kind.replace('_', ' ')} of {user}: {system_path(uac_root, p)}",
                               user=user)


# --- SSH keys ---------------------------------------------------------------------------------------------------
def fingerprint(blob_b64: str) -> Optional[str]:
    """ssh-keygen -l's SHA256 fingerprint: base64 of SHA-256 of the decoded key, unpadded."""
    try:
        raw = base64.b64decode(blob_b64, validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def split_key(line: str) -> Optional[dict]:
    """An authorized_keys line: [options] type base64 [comment]. Options may hold quoted spaces."""
    toks = re.findall(r'(?:[^\s"]|"(?:[^"\\]|\\.)*")+', line)
    for i, t in enumerate(toks):
        if _KEY_TYPES.match(t) and i + 1 < len(toks):
            return {"options": toks[0] if i == 1 else (" ".join(toks[:i]) or None), "type": t, "key": toks[i + 1],
                    "comment": " ".join(toks[i + 2:]) or None}
    return None


def ssh_keys(uac_root: Path, computer_name) -> Iterator[dict]:
    for user, home in homes(uac_root):
        for name in (".ssh/authorized_keys", ".ssh/authorized_keys2"):
            p = home / name
            if not p.is_file():
                continue
            for n, line in enumerate(read_text(p).splitlines(), 1):
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                k = split_key(line.strip())
                if not k:
                    continue
                fp = fingerprint(k["key"])
                d = {"owner": user, "key_type": k["type"], "fingerprint": fp, "comment": k["comment"],
                     "options": k["options"], "line": n,
                     "forced_command": (re.search(r'command="((?:[^"\\]|\\.)*)"', k["options"] or "") or [None, None])[1]}
                yield _rec(uac_root, "ssh_authorized_key", d, computer_name, p,
                           f"SSH key into {user}: {k['type']} {fp} {k['comment'] or ''}".rstrip()
                           + (f" (options {k['options']})" if k["options"] else ""), user=user)


def run(uac_root: Path, computer_name: Optional[str] = None) -> Iterator[dict]:
    yield from cron(uac_root, computer_name)
    yield from systemd(uac_root, computer_name)
    yield from startup_files(uac_root, computer_name)
    yield from ssh_keys(uac_root, computer_name)


def main() -> None:
    ap = argparse.ArgumentParser(description="What starts by itself on a Linux system, from a UAC collection.")
    ap.add_argument("--uac-root", type=Path, required=True, help="the collection's folder (holding uac.log)")
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--comp-name")
    args = ap.parse_args()
    write(run(args.uac_root, args.comp_name), args.output, Path(sys.argv[0]).name)


if __name__ == "__main__":
    main()
