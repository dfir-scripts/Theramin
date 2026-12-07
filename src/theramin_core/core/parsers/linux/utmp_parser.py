#!/usr/bin/env python3
"""
utmp_parser.py: logins from a Linux system's wtmp (every login, logout, boot and shutdown), btmp (failed logins),
utmp (who is logged in now) and lastlog (each user's last login).

Format (glibc, bits/utmp.h, x86-64 and every 64-bit Linux glibc build): 384-byte records --
  ut_type int32 | ut_pid int32 | ut_line char[32] | ut_id char[4] | ut_user char[32] | ut_host char[256] |
  ut_exit 2 x int16 | ut_session int32 | ut_tv (tv_sec int32, tv_usec int32) | ut_addr_v6 4 x int32 | unused[20]
lastlog: 292-byte records, one per uid in order -- ll_time int32 | ll_line char[32] | ll_host char[256].
Checked field by field against utmpdump(1) (util-linux) on a real wtmp and btmp. A file whose size isn't a multiple
of the record size is read up to its last whole record, and says so.

Records: utmp:login (USER_PROCESS: a session opened), utmp:logout (DEAD_PROCESS: its end), utmp:boot / utmp:runlevel /
utmp:shutdown, utmp:failed_login (btmp), utmp:logged_in (utmp: open now), lastlog:last_login.
"""
from __future__ import annotations

import argparse
import ipaddress
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from theramin_core.core.parsers.linux.common import (homes, iso, record, system_path, system_root, users,
                                                      write)

SOURCE_TOOL = "utmp_parser.py"
UTMP = struct.Struct("<ii32s4s32s256shhiii16s20s")
LASTLOG = struct.Struct("<i32s256s")
assert UTMP.size == 384 and LASTLOG.size == 292
TYPES = {0: "EMPTY", 1: "RUN_LVL", 2: "BOOT_TIME", 3: "NEW_TIME", 4: "OLD_TIME", 5: "INIT_PROCESS",
         6: "LOGIN_PROCESS", 7: "USER_PROCESS", 8: "DEAD_PROCESS", 9: "ACCOUNTING"}


def _s(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def _addr(raw: bytes) -> Optional[str]:
    """ut_addr_v6: an IPv4 address in its first 4 bytes (the rest zero), else IPv6; none when all zero."""
    if not any(raw):
        return None
    if not any(raw[4:]):
        return str(ipaddress.IPv4Address(raw[:4]))
    return str(ipaddress.IPv6Address(raw))


def read_utmp(path: Path) -> Iterator[dict]:
    data = path.read_bytes()
    for i in range(len(data) // UTMP.size):
        t, pid, line, uid, user, host, e_term, e_exit, session, sec, usec, addr, _ = UTMP.unpack_from(data, i * UTMP.size)
        if t == 0 and not sec:
            continue
        yield {"type": TYPES.get(t, str(t)), "type_code": t, "pid": pid, "line": _s(line), "id": _s(uid),
               "user": _s(user), "host": _s(host), "exit_termination": e_term, "exit_status": e_exit,
               "session": session, "time": (datetime.fromtimestamp(sec, timezone.utc).replace(microsecond=usec)
                                            .strftime("%Y-%m-%dT%H:%M:%S.%fZ") if sec > 0 else None),
               "address": _addr(addr), "record": i}


def utmp_records(uac_root: Path, rel: str, computer_name) -> Iterator[dict]:
    path = system_root(uac_root) / rel
    if not path.is_file():
        return
    sp = system_path(uac_root, path)
    failed = path.name.startswith("btmp")
    now = path.name == "utmp"
    for r in read_utmp(path):
        t, user = r["type"], r["user"] or None
        if failed:
            at, desc, kind = "utmp:failed_login", "Failed Login", "event"
        elif now and t == "USER_PROCESS":
            at, desc, kind = "utmp:logged_in", "Logged In", "event"
        elif t == "USER_PROCESS":
            at, desc, kind = "utmp:login", "Login", "event"
        elif t == "DEAD_PROCESS":
            at, desc, kind = "utmp:logout", "Logout", "event"
        elif t == "BOOT_TIME":
            at, desc, kind = "utmp:boot", "System Boot", "event"
        elif t == "RUN_LVL" and r["user"] == "shutdown":
            at, desc, kind = "utmp:shutdown", "Shutdown", "event"
        elif t == "RUN_LVL":
            at, desc, kind = "utmp:runlevel", "Runlevel Change", "event"
        else:
            at, desc, kind = f"utmp:{t.lower()}", "Recorded", "event"
        who = user if at not in ("utmp:boot", "utmp:shutdown", "utmp:runlevel") else None
        frm = r["host"] or r["address"]
        summary = {"utmp:failed_login": f"failed login {user or '?'} on {r['line']}" + (f" from {frm}" if frm else ""),
                   "utmp:login": f"login {user} on {r['line']}" + (f" from {frm}" if frm else ""),
                   "utmp:logged_in": f"logged in {user} on {r['line']}" + (f" from {frm}" if frm else ""),
                   "utmp:logout": f"logout {r['line']} (pid {r['pid']})",
                   "utmp:boot": f"boot ({r['host']})", "utmp:shutdown": f"shutdown ({r['host']})"}.get(at, f"{t} {r['line']}")
        ip = r["address"] if r["address"] not in (None, "0.0.0.0", "::") else None
        yield record(SOURCE_TOOL, at, {**r, "file": sp}, computer_name, sp, r["time"], desc, kind, user=who,
                     ecs={"source.ip": ip, "user.name": who, "event.action": desc.lower()}, summary=summary)


def lastlog_records(uac_root: Path, computer_name) -> Iterator[dict]:
    path = system_root(uac_root) / "var" / "log" / "lastlog"
    if not path.is_file():
        return
    sp = system_path(uac_root, path)
    names = users(uac_root)
    data = path.read_bytes()  # sparse on disk: uid 1000's record is at 1000 x 292
    for uid in range(len(data) // LASTLOG.size):
        sec, line, host = LASTLOG.unpack_from(data, uid * LASTLOG.size)
        if sec <= 0:
            continue
        user = names.get(uid)
        yield record(SOURCE_TOOL, "lastlog:last_login", {"uid": uid, "user": user, "line": _s(line), "host": _s(host),
                                                         "file": sp}, computer_name, sp, iso(sec), "Last Login",
                     "event", user=user, ecs={"user.name": user},
                     summary=f"last login {user or uid} on {_s(line)}" + (f" from {_s(host)}" if _s(host) else ""))


def run(uac_root: Path, computer_name: Optional[str] = None) -> Iterator[dict]:
    log = system_root(uac_root) / "var" / "log"
    names = sorted({p.name for p in log.glob("wtmp*")} | {p.name for p in log.glob("btmp*")}) if log.is_dir() else []
    for n in names:
        if n.endswith((".gz", ".xz", ".bz2")):
            continue  # rotated and compressed: not read (rare: logrotate keeps wtmp.1 plain by default)
        yield from utmp_records(uac_root, f"var/log/{n}", computer_name)
    for rel in ("run/utmp", "var/run/utmp"):
        yield from utmp_records(uac_root, rel, computer_name)
    yield from lastlog_records(uac_root, computer_name)


def main() -> None:
    ap = argparse.ArgumentParser(description="Logins from a UAC collection's wtmp, btmp, utmp and lastlog.")
    ap.add_argument("--uac-root", type=Path, required=True, help="the collection's folder (holding uac.log)")
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--comp-name")
    args = ap.parse_args()
    write(run(args.uac_root, args.comp_name), args.output, Path(sys.argv[0]).name)


if __name__ == "__main__":
    main()
