#!/usr/bin/env python3
"""
linux_system_parser.py: a UAC collection's system and accounts.

- linux:collection -- uac.log: UAC's version, the host name, operating system, time zone, mount point, the user it ran
  as, the command line, and the collection's start and end (its own lines' times).
- linux:system -- /etc/os-release (name, version, ID; UAC copies it as the link it is on Ubuntu, not the file it
  points to, so /etc/lsb-release next), /etc/hostname, /etc/timezone or the /etc/localtime link (from the bodyfile),
  /etc/machine-id, the kernel (live_response/system/uname_-a.txt).
- linux:account -- each /etc/passwd entry: uid, gid, home, shell, groups (/etc/group), and from /etc/shadow the
  password's state (a hash and its type, locked "!", none "*", empty: anyone logs in), its last change (days since
  1970 -> a date), minimum/maximum age, expiry. The hash itself is never written. linux:account_event: one record per
  dated shadow field (password changed, account expires), so each has its place on the timeline.
- linux:sudo_rule -- each rule line of /etc/sudoers and /etc/sudoers.d/* (who may run what as whom).
Formats: passwd(5), shadow(5), group(5), os-release(5), sudoers(5).
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

from theramin_core.core.parsers.linux.common import (is_offline, mount_point, mtime, read_text, record, system_path,
                                                      system_root, uac_info, write)

SOURCE_TOOL = "linux_system_parser.py"
HASHES = {"1": "MD5", "2a": "bcrypt", "2b": "bcrypt", "2y": "bcrypt", "5": "SHA-256", "6": "SHA-512", "y": "yescrypt",
          "gy": "gost-yescrypt", "7": "scrypt", "sha1": "SHA-1 (NetBSD)"}
ADMIN_GROUPS = {"root", "sudo", "wheel", "adm", "admin", "docker", "lxd", "libvirt", "disk", "shadow"}


def _day(n: str) -> Optional[str]:
    if not n.strip().lstrip("-").isdigit() or int(n) <= 0:
        return None
    return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(days=int(n))).strftime("%Y-%m-%d")


def _hash_state(h: str) -> tuple[str, Optional[str]]:
    if h == "":
        return "empty (no password needed)", None
    if h in ("*", "!*", "!!") or h.startswith("*"):
        return "no password (can't log in with one)", None
    locked = h.startswith("!")
    core = h.lstrip("!")
    if not core:  # "!" alone: locked, and no password behind the lock (Ubuntu's system accounts)
        return "locked, no password", None
    kind = HASHES.get(core.split("$")[1], f"${core.split('$')[1]}$") if core.startswith("$") and core.count("$") >= 2 \
        else ("DES" if len(core) == 13 else "unknown")
    return ("locked, " if locked else "") + "password set", kind


def _kv(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def _localtime_link(uac_root: Path) -> Optional[str]:
    body = Path(uac_root) / "bodyfile" / "bodyfile.txt"
    if body.is_file():
        mp = mount_point(uac_root)
        start = "0|" + (mp if is_offline(mp) else "") + "/etc/localtime -> "
        with open(body, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith(start):
                    target = line.split("|", 2)[1].split(" -> ", 1)[1]
                    return target.split("zoneinfo/", 1)[-1]
    return None


def collection(uac_root: Path, computer_name) -> Iterator[dict]:
    info = uac_info(uac_root)
    if info:
        offline = is_offline(mount_point(uac_root, info))
        info["offline"] = offline
        if offline:  # the machine UAC ran on, not the system collected (an image mounted there)
            for k in ("CPU", "Memory size"):
                info.pop(k, None)
        yield record(SOURCE_TOOL, "linux:collection", info, computer_name, "uac.log", info.get("started"),
                     "Collection Started", summary=f"UAC {info.get('UAC version', '?')} "
                     f"{'offline collection (a mounted image)' if offline else 'collection'} of "
                     f"{info.get('Hostname', '?')} ({info.get('Operating system', '?')}), time zone "
                     f"{info.get('Time zone', '?')}, run as {info.get('Running as', '?')}")


def system(uac_root: Path, computer_name) -> Iterator[dict]:
    root = system_root(uac_root)
    d: dict = {}
    for rel in ("etc/os-release", "usr/lib/os-release"):
        p = root / rel
        if p.is_file():
            osr = _kv(read_text(p))
            d.update({"os_name": osr.get("PRETTY_NAME") or osr.get("NAME"), "os_id": osr.get("ID"),
                      "os_version": osr.get("VERSION_ID"), "os_codename": osr.get("VERSION_CODENAME")})
            break
    lsb = root / "etc" / "lsb-release"
    if not d.get("os_name") and lsb.is_file():
        kv = _kv(read_text(lsb))
        d.update({"os_name": kv.get("DISTRIB_DESCRIPTION"), "os_id": (kv.get("DISTRIB_ID") or "").lower() or None,
                  "os_version": kv.get("DISTRIB_RELEASE"), "os_codename": kv.get("DISTRIB_CODENAME")})
    uname = Path(uac_root) / "live_response" / "system" / "uname_-a.txt"
    if uname.is_file() and read_text(uname).strip():
        d["kernel"] = read_text(uname).strip().splitlines()[0]
    for key, rel in (("hostname", "etc/hostname"), ("time_zone", "etc/timezone"), ("machine_id", "etc/machine-id")):
        p = root / rel
        if p.is_file():
            d[key] = read_text(p).strip().splitlines()[0] if read_text(p).strip() else None
    d.setdefault("time_zone", _localtime_link(uac_root))
    if d:
        yield record(SOURCE_TOOL, "linux:system", d, computer_name, "/etc/os-release",
                     summary=f"{d.get('os_name') or '?'}, host {d.get('hostname') or '?'}, time zone {d.get('time_zone') or '?'}")


def accounts(uac_root: Path, computer_name) -> Iterator[dict]:
    root = system_root(uac_root)
    passwd, shadow, group = root / "etc" / "passwd", root / "etc" / "shadow", root / "etc" / "group"
    if not passwd.is_file():
        return
    members: dict[str, list] = {}
    primary: dict[str, str] = {}
    if group.is_file():
        for line in read_text(group).splitlines():
            f = line.split(":")
            if len(f) >= 4:
                primary[f[2]] = f[0]
                for u in filter(None, f[3].split(",")):
                    members.setdefault(u, []).append(f[0])
    sh: dict[str, list] = {}
    try:
        shadow_text = read_text(shadow) if shadow.is_file() else ""
    except OSError as e:  # mode 000 on the system; a collection extracted by a user other than root can't read it
        print(f"warning: /etc/shadow not read ({e.strerror}): accounts without password state", file=sys.stderr)
        shadow_text = ""
    if shadow_text:
        for line in shadow_text.splitlines():
            f = line.split(":")
            if len(f) >= 2:
                sh[f[0]] = f
    sp = system_path(uac_root, passwd)
    for line in read_text(passwd).splitlines():
        f = line.split(":")
        if len(f) < 7 or line.startswith("#"):
            continue
        name, _, uid, gid, gecos, home, shell = f[:7]
        groups = sorted(set(members.get(name, [])) | ({primary[gid]} if gid in primary else set()))
        d = {"user": name, "uid": int(uid) if uid.isdigit() else uid, "gid": int(gid) if gid.isdigit() else gid,
             "gecos": gecos, "home": home, "shell": shell, "groups": groups,
             "login_shell": not shell.endswith(("nologin", "/false", "/sync", "/shutdown", "/halt")),
             "admin_groups": sorted(set(groups) & ADMIN_GROUPS), "uid_0": uid == "0"}
        s = sh.get(name)
        if s:
            state, kind = _hash_state(s[1])
            d.update({"password": state, "hash_type": kind, "password_changed": _day(s[2]) if len(s) > 2 else None,
                      "password_min_days": s[3] if len(s) > 3 else None, "password_max_days": s[4] if len(s) > 4 else None,
                      "account_expires": _day(s[7]) if len(s) > 7 else None})
        notes = [n for n, on in (("uid 0", d["uid_0"] and name != "root"), ("no password needed", d.get("password", "").startswith("empty")),
                                 (f"in {', '.join(d['admin_groups'])}", bool(d["admin_groups"]))) if on]
        yield record(SOURCE_TOOL, "linux:account", d, computer_name, sp, user=name, ecs={"user.name": name},
                     summary=f"{name} uid {uid} {shell} {d.get('password', '')}" + (f" ({'; '.join(notes)})" if notes else ""))
        can_log_in = d["login_shell"] or d.get("password", "").endswith("password set") or \
            d.get("password", "").startswith("empty")
        for field, desc in (("password_changed", "Password Last Changed"), ("account_expires", "Account Expires")):
            if d.get(field) and can_log_in:  # system accounts' install-day dates: no event of their own
                yield record(SOURCE_TOOL, "linux:account_event", {"user": name, "uid": d["uid"], "event": desc,
                                                                  "date": d[field]},
                             computer_name, "/etc/shadow", d[field] + "T00:00:00Z", desc, "event", user=name,
                             ecs={"user.name": name}, summary=f"{desc.lower()}: {name} ({d[field]}, a day: shadow keeps no time)")


def sudo_rules(uac_root: Path, computer_name) -> Iterator[dict]:
    root = system_root(uac_root)
    files = [root / "etc" / "sudoers"] + sorted((root / "etc" / "sudoers.d").glob("*"))
    for p in files:
        if not p.is_file():
            continue
        sp, when = system_path(uac_root, p), mtime(p)
        text = read_text(p).replace("\\\n", " ")
        for n, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#") and not s.startswith(("#include", "#includedir")) or s.startswith("Defaults"):
                continue
            yield record(SOURCE_TOOL, "linux:sudo_rule", {"rule": s, "file": sp, "line": n, "file_modified": when},
                         computer_name, sp, when, "File Modified", summary=f"sudo: {s}")


def run(uac_root: Path, computer_name: Optional[str] = None) -> Iterator[dict]:
    yield from collection(uac_root, computer_name)
    yield from system(uac_root, computer_name)
    yield from accounts(uac_root, computer_name)
    yield from sudo_rules(uac_root, computer_name)


def main() -> None:
    ap = argparse.ArgumentParser(description="A UAC collection's system and accounts.")
    ap.add_argument("--uac-root", type=Path, required=True, help="the collection's folder (holding uac.log)")
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--comp-name")
    ap.add_argument("--info", action="store_true", help="print the host name and time zone (theramin reads them)")
    args = ap.parse_args()
    if args.info:
        info = uac_info(args.uac_root)
        sysrec = next(system(args.uac_root, None), {"data": {}})["data"]
        print(f"{info.get('Hostname') or sysrec.get('hostname') or ''}\t{info.get('Time zone') or sysrec.get('time_zone') or ''}"
              f"\t{info.get('Operating system') or ''}\t{(info.get('started') or '')[:4]}")
        return
    write(run(args.uac_root, args.comp_name), args.output, Path(sys.argv[0]).name)


if __name__ == "__main__":
    main()
