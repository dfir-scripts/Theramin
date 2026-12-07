"""A live UAC collection's processes and network sockets (live_response/process, live_response/network).

UAC (artifacts/live_response/process/ps.yaml, procfs_information.yaml, hash_running_processes.yaml and
network/ss.yaml, netstat.yaml) runs, among others:
- `ps -eo user,pid,ppid,pcpu,pmem,tty,stat,lstart,args`: each process with its start time (lstart: "Sun Nov 15
  10:39:17 2026", the system's local time). Without it, `ps -ef` (no start date).
- `ls -l /proc/[0-9]*/exe` (running_processes_full_paths.txt) and `ls -l /proc/[0-9]*/cwd`: the program file and the
  working folder; "(deleted)" after the target when the file was deleted or replaced since the process started.
- the md5 and sha1 of each /proc/<pid>/exe (hash_running_processes.md5, .sha1).
- for each pid, proc/<pid>/: comm.txt, status.txt (cat), cmdline.txt and environ.txt (strings of the NUL-separated
  files: one argument or variable a line).
- hidden_pids_for_ps_command.txt: each pid in /proc that `ps ax` (run again for each pid) didn't list. A process that
  ended, or started, between the two looks hidden too.
- `ss -tanp` and `ss -uanp`: TCP and UDP sockets with their processes (users:(("name",pid=N,fd=N),...)); without ss,
  `netstat -anp` (PID/Program name).

Records: linux:process (one per pid; the time is its start) and linux:connection (one per socket; the time is the
collection's). A live collection only: an offline one (a disk image) has no live_response.

Also its packages, storage, containers and network settings (live_config.py: linux:package, linux:package_check,
linux:mount, linux:block_device, linux:container, linux:container_change, linux:container_image, linux:interface,
linux:route, linux:neighbor, linux:firewall_rule, linux:firewall_ruleset, linux:dns); of these an offline collection
gives the packages, from /var/lib/dpkg/status.
"""
from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import live_config
from .common import iter_lines, read_text, record, uac_info, users, write

SOURCE_TOOL = "linux_live_parser.py"
# libraries a package preloads from its own tree (snapd's bindtextdomain.so) or the system's: not a note.
# /usr/local/lib is left out on purpose: that is where a hand-installed preload (a rootkit's) goes
PRELOAD_USUAL = ("/snap/", "/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/", "/usr/libexec/")
TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/")
# environment variables worth showing: how a process was reached (SSH_CONNECTION, SUDO_USER), what it loads
# (LD_PRELOAD) and whether its history is kept (HISTFILE=/dev/null)
ENV_KEPT = ("LD_PRELOAD", "LD_LIBRARY_PATH", "SSH_CONNECTION", "SSH_CLIENT", "SUDO_USER", "SUDO_COMMAND", "HISTFILE",
            "PWD", "USER", "LOGNAME")
_LINK = re.compile(r"^\S+\s+\d+\s+\S+\s+\S+\s+\d+\s+\w{3}\s+\d+\s+[\d:]+\s+/proc/(\d+)/(exe|cwd)(?: -> (.*))?$")
_USERS = re.compile(r'\("((?:[^"\\]|\\.)*)",pid=(\d+),fd=(\d+)\)')


def _zone(uac_root: Path) -> timezone | ZoneInfo:
    """The system's time zone at collection: uac.log's "Time zone", else the offset on its own lines, else UTC."""
    info = uac_info(uac_root)
    name = info.get("Time zone")
    if name:
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    p = uac_root / "uac.log"
    if p.is_file():
        for line in iter_lines(p):
            m = re.match(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ([+-])(\d\d)(\d\d) ", line)
            if m:
                d = timedelta(hours=int(m[2]), minutes=int(m[3]))
                return timezone(d if m[1] == "+" else -d)
    return timezone.utc


def _lstart(text: str, tz) -> Optional[str]:
    try:
        t = datetime.strptime(" ".join(text.split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return t.replace(tzinfo=tz).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _links(path: Path, kind: str) -> dict[int, tuple[Optional[str], bool]]:
    """pid -> (target, deleted) from `ls -l /proc/[0-9]*/<kind>`: no target for a kernel thread (or no access)."""
    out = {}
    if path.is_file():
        for line in iter_lines(path):
            m = _LINK.match(line.strip())
            if m and m[2] == kind:
                t = m[3]
                deleted = bool(t and t.endswith(" (deleted)"))
                out[int(m[1])] = (t[:-len(" (deleted)")] if deleted else t, deleted)
    return out


def _hashes(path: Path) -> dict[int, str]:
    out = {}
    if path.is_file():
        for line in iter_lines(path):
            m = re.match(r"^([0-9a-f]{32,64})\s+\*?/proc/(\d+)/exe$", line.strip())
            if m:
                out[int(m[2])] = m[1]
    return out


def _status(path: Path) -> dict:
    d = {}
    if path.is_file():
        for line in read_text(path).splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                d[k.strip()] = v.strip()
    return d


def _lines(path: Path) -> list[str]:
    return [l for l in read_text(path).splitlines() if l] if path.is_file() else []


def _ps(proc: Path, tz) -> dict[int, dict]:
    """pid -> what ps said: the lstart listing, else ps -ef."""
    out: dict[int, dict] = {}
    p = proc / "ps_-eo_user_pid_ppid_pcpu_pmem_tty_stat_lstart_args.txt"
    if p.is_file():
        for line in list(iter_lines(p))[1:]:
            f = line.split(None, 12)
            if len(f) < 12 or not f[1].isdigit():
                continue
            out[int(f[1])] = {"ps_user": f[0], "ppid": int(f[2]) if f[2].isdigit() else None, "cpu": f[3], "mem": f[4],
                              "tty": None if f[5] == "?" else f[5], "stat": f[6], "started": _lstart(" ".join(f[7:12]), tz),
                              "command": f[12] if len(f) > 12 else None}
        return out
    p = proc / "ps_-ef.txt"
    if p.is_file():
        for line in list(iter_lines(p))[1:]:
            f = line.split(None, 7)
            if len(f) >= 7 and f[1].isdigit():
                out[int(f[1])] = {"ps_user": f[0], "ppid": int(f[2]) if f[2].isdigit() else None,
                                  "tty": None if f[5] == "?" else f[5], "command": f[7] if len(f) > 7 else None}
    return out


def processes(uac_root: Path, computer_name: Optional[str]) -> Iterator[dict]:
    proc = uac_root / "live_response" / "process"
    if not proc.is_dir():
        return
    tz = _zone(uac_root)
    names = users(uac_root)
    ps = _ps(proc, tz)
    exe = _links(proc / "running_processes_full_paths.txt", "exe")
    cwd = _links(proc / "ls_-l_proc_pid_cwd.txt", "cwd")
    md5, sha1 = _hashes(proc / "hash_running_processes.md5"), _hashes(proc / "hash_running_processes.sha1")
    hidden = {int(x) for x in _lines(proc / "hidden_pids_for_ps_command.txt") if x.strip().isdigit()}
    dirs = {int(d.name): d for d in (proc / "proc").glob("[0-9]*") if d.is_dir() and d.name.isdigit()} \
        if (proc / "proc").is_dir() else {}
    for pid in sorted(set(ps) | hidden):
        d = dict(ps.get(pid, {}))
        pd = dirs.get(pid)
        st = _status(pd / "status.txt") if pd else {}
        uid = st.get("Uid", "").split()[0] if st.get("Uid") else None
        user = names.get(int(uid)) if uid and uid.isdigit() else None
        d.update({"pid": pid, "uid": int(uid) if uid and uid.isdigit() else None, "user": user or d.get("ps_user")})
        if d.get("ppid") is None and st.get("PPid", "").isdigit():
            d["ppid"] = int(st["PPid"])
        d["name"] = (_lines(pd / "comm.txt") or [None])[0] if pd else None
        d["name"] = d["name"] or st.get("Name")
        args = _lines(pd / "cmdline.txt") if pd else []
        if args and not d.get("command"):
            d["command"] = " ".join(args)
        e, deleted = exe.get(pid, (None, False))
        d.update({"exe": e, "exe_deleted": deleted, "cwd": cwd.get(pid, (None, False))[0],
                  "md5": md5.get(pid), "sha1": sha1.get(pid)})
        env = {}
        for line in _lines(pd / "environ.txt") if pd else []:
            k, _, v = line.partition("=")
            if k in ENV_KEPT:
                env[k] = v
        if env:
            d["environment"] = env
        d["hidden_from_ps"] = pid in hidden
        if pid in hidden:
            d["seen_in_proc_later"] = bool(pd and any(pd.iterdir()))
        d["kernel_thread"] = bool((pid == 2 or d.get("ppid") == 2) and not e)
        # what's worth a look: the program somewhere temporary or only in memory, a name dressed as a kernel thread
        notes = []
        if e and (e.startswith("/memfd:") or e.startswith(TEMP_PREFIXES)):
            notes.append("runs from memory (memfd)" if e.startswith("/memfd:") else "runs from a temporary folder")
        if e and not d["kernel_thread"] and (d.get("command") or "").startswith("[") and (d.get("command") or "").endswith("]"):
            notes.append("named like a kernel thread but runs a file")
        if deleted:
            notes.append("its program file was deleted or replaced since it started")
        preload = [x for x in re.split(r"[:\s]+", env.get("LD_PRELOAD", "")) if x]
        if any(not x.startswith(PRELOAD_USUAL) for x in preload):
            notes.append("LD_PRELOAD outside the system's libraries")
        if pid in hidden:
            notes.append("not listed by ps")
        d["notes"] = notes
        d = {k: v for k, v in d.items() if v not in (None, "", {})}
        src = f"/proc/{pid}" if pd else "live_response/process"
        yield record(SOURCE_TOOL, "linux:process", d, computer_name, src, timestamp=d.get("started"),
                     desc="Process Started", kind="event", user=d.get("user"),
                     # normalize copies data.ecs's source, destination, user (... not process: its fields are in data)
                     ecs={"user.name": d.get("user")},
                     summary=f"pid {pid} {d.get('user') or '?'}: {d.get('command') or d.get('name') or '?'}"
                             + (f" ({'; '.join(notes)})" if notes else ""))


def _split_addr(text: str) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """'127.0.0.53%lo:53', '[::ffff:192.0.2.1]:443', '*:22', '0.0.0.0:*' -> (address, port, interface)."""
    if ":" not in text:
        return text or None, None, None
    addr, port = text.rsplit(":", 1)
    iface = None
    if "%" in addr:
        addr, iface = addr.split("%", 1)
        iface = iface.rstrip("]")
    addr = addr.strip("[]")
    return (None if addr in ("*", "") else addr), (None if port == "*" else port), iface


def _ss(path: Path, proto: str) -> Iterator[dict]:
    rows = list(iter_lines(path))
    for line in rows[1:]:
        f = line.split(None, 5)
        if len(f) < 5:
            continue
        la, lp, li = _split_addr(f[3])
        ra, rp, _ = _split_addr(f[4])
        procs = [{"name": n, "pid": int(p), "fd": int(fd)} for n, p, fd in _USERS.findall(f[5] if len(f) > 5 else "")]
        yield {"protocol": proto, "state": f[0], "local_address": la, "local_port": lp, "interface": li,
               "remote_address": ra, "remote_port": rp, "processes": procs, "source": path.name}


def _netstat(path: Path) -> Iterator[dict]:
    for line in iter_lines(path):
        f = line.split()
        if not f or f[0] not in ("tcp", "tcp6", "udp", "udp6"):
            continue
        tcp = f[0].startswith("tcp")
        if len(f) < (7 if tcp else 6):
            continue
        # a connected UDP socket has a state column too (ESTABLISHED), before PID/Program name
        has_state = tcp or (len(f) > 5 and f[5].isalpha() and f[5].isupper())
        state = f[5] if has_state else ("ESTAB" if not f[4].endswith(":*") else "UNCONN")
        prog = (f[6] if len(f) > 6 else "-") if has_state else (f[5] if len(f) > 5 else "-")
        la, lp, _ = _split_addr(f[3])
        ra, rp, _ = _split_addr(f[4])
        procs = []
        if "/" in prog:
            p, n = prog.split("/", 1)
            if p.isdigit():
                procs.append({"name": n, "pid": int(p)})
        yield {"protocol": "tcp" if tcp else "udp", "state": {"ESTABLISHED": "ESTAB"}.get(state, state),
               "local_address": la, "local_port": lp, "remote_address": None if ra in ("0.0.0.0", "::") else ra,
               "remote_port": rp, "processes": procs, "source": path.name}


def connections(uac_root: Path, computer_name: Optional[str]) -> Iterator[dict]:
    net = uac_root / "live_response" / "network"
    if not net.is_dir():
        return
    info = uac_info(uac_root)
    when = info.get("started")
    rows: list[dict] = []
    if (net / "ss_-tanp.txt").is_file() or (net / "ss_-uanp.txt").is_file():
        for name, proto in (("ss_-tanp.txt", "tcp"), ("ss_-uanp.txt", "udp")):
            if (net / name).is_file():
                rows += list(_ss(net / name, proto))
    elif (net / "netstat_-anp.txt").is_file():
        rows = list(_netstat(net / "netstat_-anp.txt"))
    for r in rows:
        if r["remote_address"] in ("0.0.0.0", "::"):
            r["remote_address"] = None
        r["listening"] = r["state"] == "LISTEN" or (r["protocol"] == "udp" and r["state"] == "UNCONN")
        p = r["processes"][0] if r["processes"] else {}
        r["pid"], r["process"] = p.get("pid"), p.get("name")
        d = {k: v for k, v in r.items() if v not in (None, "", [])}
        local = f"{r['local_address'] or '*'}:{r['local_port'] or '*'}"
        remote = f"{r['remote_address'] or '*'}:{r['remote_port'] or '*'}"
        yield record(SOURCE_TOOL, "linux:connection", d, computer_name, f"live_response/network/{r['source']}",
                     timestamp=when, desc="Collected", kind="event",
                     ecs={"source.ip": r["local_address"],
                          "source.port": int(r["local_port"]) if (r["local_port"] or "").isdigit() else None,
                          "destination.ip": r["remote_address"],
                          "destination.port": int(r["remote_port"]) if (r["remote_port"] or "").isdigit() else None},
                     summary=f"{r['protocol']} {r['state']} {local} -> {remote}"
                             + (f" {r['process']} ({r['pid']})" if r["process"] else ""))


def run(uac_root: Path, computer_name: Optional[str] = None) -> Iterator[dict]:
    uac_root = Path(uac_root)
    yield from processes(uac_root, computer_name)
    yield from connections(uac_root, computer_name)
    yield from live_config.run(uac_root, computer_name)


def main() -> None:
    ap = argparse.ArgumentParser(description="Processes, sockets, packages, storage, containers and network settings from a "
                                             "UAC collection (live_response; packages also from an offline one).")
    ap.add_argument("--uac-root", type=Path, required=True, help="the collection's folder (holding uac.log)")
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--comp-name")
    args = ap.parse_args()
    write(run(args.uac_root, args.comp_name), args.output, Path(sys.argv[0]).name)


if __name__ == "__main__":
    main()
