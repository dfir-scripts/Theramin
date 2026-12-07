#!/usr/bin/env python3
"""
bodyfile_parser.py: a UAC collection's bodyfile/bodyfile.txt as the file system timeline (what $MFT is for Windows).

Format: The Sleuth Kit's bodyfile 3, as UAC writes it with stat -c "0|%N|%i|%A|%u|%g|%s|%X|%Y|%Z|%W" (or its statx
tool): MD5 (0) | name | inode | mode | uid | gid | size | atime | mtime | ctime | birth time, the times in seconds
since 1970. Seen in a real collection (UAC 3.4.0, Ubuntu): names written as they are, spaces included; a symbolic
link as "name -> target"; a file system with no birth time (squashfs, a snap) writes 0 for it, and vfat's /boot/efi
left the field out (10 fields). A time of 0 is no time. A name holding "|" can't be told apart: such a line is read
from both ends (the five numbers and the mode after the name are fixed).

One record per entry (linux:file), timestamp its modified time ("Modified"); its access, change and birth times are
in data. The owner's name comes from /etc/passwd.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Iterator, Optional

from theramin_core.core.parsers.linux.common import ERRORS, iso, mount_point, on_system, record, users, write

SOURCE_TOOL = "bodyfile_parser.py"
TYPES = {"-": "file", "d": "dir", "l": "symlink", "c": "char_device", "b": "block_device", "p": "fifo", "s": "socket"}


def parse_line(line: str) -> Optional[dict]:
    f = line.split("|")
    if len(f) < 10:
        return None
    if len(f) > 11:  # "|" in the name: everything between the first field and the last nine
        tail = f[-9:] if f[-9][:1] in TYPES or len(f[-9]) == 10 else f[-8:] + [""]
        f = [f[0], "|".join(f[1:len(f) - len(tail)])] + tail
    md5, name, inode, mode, uid, gid, size, atime, mtime, ctime = f[:10]
    btime = f[10] if len(f) > 10 else ""
    target = None
    if mode.startswith("l") and " -> " in name:
        name, target = name.split(" -> ", 1)
    try:
        return {"path": name, "link_target": target, "inode": int(inode) if inode.isdigit() else inode, "mode": mode,
                "type": TYPES.get(mode[:1], "other"), "uid": int(uid) if uid.isdigit() else None,
                "gid": int(gid) if gid.isdigit() else None, "size": int(size) if size.isdigit() else None,
                "accessed": iso(atime), "modified": iso(mtime), "changed": iso(ctime), "born": iso(btime),
                "md5": md5 if md5 not in ("0", "") else None}
    except ValueError:
        return None


def run(path: Path, uac_root: Optional[Path], computer_name: Optional[str] = None, stats: Optional[dict] = None) -> Iterator[dict]:
    names = users(uac_root) if uac_root else {}
    mp = mount_point(uac_root) if uac_root else "/"
    stats = stats if stats is not None else {}
    with open(path, encoding="utf-8", errors=ERRORS) as fh:
        for n, line in enumerate(fh, 1):
            d = parse_line(line.rstrip("\n"))
            if d is None:
                stats["unread"] = stats.get("unread", 0) + 1
                continue
            d["path"] = on_system(d["path"], mp)
            d["owner"] = names.get(d["uid"])
            d["line"] = n
            p = d["path"]
            yield record(SOURCE_TOOL, "linux:file", d, computer_name, "bodyfile/bodyfile.txt", d["modified"], "Modified",
                         "config", ecs={"file.path": p, "file.name": p.rsplit("/", 1)[-1] or "/", "file.size": d["size"],
                                        "file.owner": d["owner"]},
                         summary=f"{d['mode']} {d['owner'] or d['uid']} {d['size']} {p}" + (f" -> {d['link_target']}" if d["link_target"] else ""))


def main() -> None:
    ap = argparse.ArgumentParser(description="A UAC collection's bodyfile as the file system timeline.")
    ap.add_argument("--uac-root", type=Path, required=True, help="the collection's folder (holding uac.log)")
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--comp-name")
    args = ap.parse_args()
    body = args.uac_root / "bodyfile" / "bodyfile.txt"
    if not body.is_file():
        print(f"{Path(sys.argv[0]).name}: nothing found (no bodyfile/bodyfile.txt)", file=sys.stderr)
        return
    stats: dict = {}
    write(run(body, args.uac_root, args.comp_name, stats), args.output, Path(sys.argv[0]).name)
    if stats.get("unread"):
        print(f"WARNING: {stats['unread']} bodyfile line(s) not read", file=sys.stderr)


if __name__ == "__main__":
    main()
