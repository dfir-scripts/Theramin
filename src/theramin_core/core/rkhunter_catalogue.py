#!/usr/bin/env python3
"""rkhunter's known rootkit files and folders (rkhunter 1.4.6, Copyright 2003-2017 Michael Boelen and the rkhunter
project, GPL-2.0-or-later), for the case summary's rootkit section of Linux hosts (case_report/linux_rootkits.py).

Kept in reference/rkhunter/: rootkits.json -- each rootkit rkhunter's "known rootkit files and directories" test
checks on Linux, with its files and folders, and its "possible rootkit files and directories" list (FILESCAN:
file or folder, path, what it is) -- and SOURCE.json (the rkhunter script's version, SHA-256 and where it came from).

The lists are read by bash itself from rkhunter's own code, not by a parser of its shell: its variable-setting
function (do_system_check_initialisation, assignments only: checked before running it) and its rootkit test
(rootkit_file_dir_checks) are run in an empty environment with scanrootkit replaced by a printer and the
macOS/BSD/Solaris-only rootkits switched off, as rkhunter does on Linux; display prints the messages naming a
rootkit and a folder its hand-written blocks check (Phalanx2's extended test, its default mode's three folders).
Kernel symbols (/proc/kallsyms) and the w0rm string in /etc/passwd aren't in it: a collection has no kallsyms. rkhunter's default mode, matched by the page:
a listed file is found when it is a regular file there (test -f), a folder when it is a folder (test -d); a % in a
path is a space.

Refresh: scripts/update_rkhunter.sh [RKHUNTER_SCRIPT] (default: Ubuntu's rkhunter package, downloaded and unpacked,
never installed), then reinstall.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOGUE_DIR = HERE / "reference" / "rkhunter"
CATALOGUE = CATALOGUE_DIR / "rootkits.json"
SOURCE = CATALOGUE_DIR / "SOURCE.json"
LICENCE = "GPL-2.0-or-later (rkhunter: Copyright 2003-2017 Michael Boelen and the rkhunter project)"

EXTRACT = r'''
set -u
check_test() { return 0; }
# rkhunter's own messages naming a rootkit and a folder its hand-written blocks check (Phalanx2's extended test)
display() {
  local last="${@: -1}"
  case " $* " in
    *" ROOTKIT_FILES_DIRS_NAME_LOG "*) printf 'R\t%s\n' "$last" ;;
    *" ROOTKIT_FILES_DIRS_DIR "*) printf 'D\t%s\n' "$last" ;;
  esac
}
scanrootkit() {
  printf 'R\t%s\n' "$SCAN_ROOTKIT"
  for f in $SCAN_FILES; do printf 'F\t%s\n' "$f"; done
  for d in $SCAN_DIRS; do printf 'D\t%s\n' "$d"; done
}
MACOSX=0 SUNOS=0 BSDOS=0 LINUXOS=1 VERBOSE_LOGGING=1 ROOTKIT_PHALANX2_DIRTESTVAL=0 FIND_CMD=false ROOTKIT_COUNT=0 ROOTKIT_FAILED_COUNT=0 ROOTKIT_FAILED_NAMES=""
set +u
. "$1"
. "$2"
do_system_check_initialisation
rootkit_file_dir_checks
printf '%s\n' "$FILESCAN" | while IFS= read -r line; do printf 'S\t%s\n' "$line"; done
'''


def _function(script: str, name: str) -> str:
    m = re.search(rf"^{name}\(\) \{{\n.*?^}}\n", script, re.M | re.S)
    if not m:
        raise ValueError(f"rkhunter's {name} isn't in the script")
    return m.group(0)


def _assignments_only(body: str) -> None:
    """Refuse a definitions function that does anything but assign: it is run by bash."""
    if re.search(r"`|\$\(|\beval\b|\bsource\b|^\s*\.\s", body, re.M):
        raise ValueError("rkhunter's do_system_check_initialisation runs commands: read it before running it")


def extract(script_path: Path) -> dict:
    text = script_path.read_text(encoding="utf-8", errors="replace")
    # PROGRAM_version="${RKH_VER_MAJ}.${RKH_VER_MIN}.6", the parts set above it
    parts = {k: v for k, v in re.findall(r'^(RKH_VER_MAJ|RKH_VER_MIN)="?([0-9]+)"?', text, re.M)}
    m = re.search(r'^PROGRAM_version="([^"]+)"', text, re.M)
    version = re.sub(r"\$\{(RKH_VER_MAJ|RKH_VER_MIN)\}", lambda x: parts.get(x[1], "?"), m[1]) if m else None
    defs, checks = _function(text, "do_system_check_initialisation"), _function(text, "rootkit_file_dir_checks")
    _assignments_only(defs)
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "defs.sh").write_text(defs)
        (Path(tmp) / "checks.sh").write_text(checks)
        out = subprocess.run(["env", "-i", "PATH=/usr/bin:/bin", "bash", "-c", EXTRACT, "x",
                              str(Path(tmp) / "defs.sh"), str(Path(tmp) / "checks.sh")],
                             capture_output=True, text=True, timeout=60, cwd=tmp)
    if out.returncode != 0:
        raise ValueError(f"bash couldn't read rkhunter's lists: {out.stderr[-500:]}")
    rootkits, possible = [], []
    for line in out.stdout.splitlines():
        kind, _, value = line.partition("\t")
        if kind == "R":
            rootkits.append({"name": value, "files": [], "dirs": []})
        elif kind in ("F", "D") and rootkits and value:
            rootkits[-1]["files" if kind == "F" else "dirs"].append(value.replace("%", " "))
        elif kind == "S" and value.strip():
            typ, _, rest = value.strip().partition(":")
            path, _, info = rest.partition(":")
            if typ in ("file", "dir") and path:
                possible.append({"type": typ, "path": path.replace("%", " "), "info": info})
    for r in rootkits:   # a hand-written block's folder found here is named twice by rkhunter's messages
        r["files"], r["dirs"] = list(dict.fromkeys(r["files"])), list(dict.fromkeys(r["dirs"]))
    rootkits = [r for r in rootkits if r["files"] or r["dirs"]]
    return {"rkhunter_version": version, "rootkits": rootkits, "possible": possible}


@functools.lru_cache(maxsize=1)
def load() -> dict:
    try:
        data = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"rootkits": [], "possible": []}
    return data if isinstance(data, dict) else {"rootkits": [], "possible": []}


def source() -> dict:
    try:
        return json.loads(SOURCE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def by_path() -> dict:
    """{path: [(kind "file" | "dir", rootkit or None, what)]} over both lists."""
    out: dict = {}
    data = load()
    for r in data.get("rootkits", []):
        for p in r["files"]:
            out.setdefault(p, []).append(("file", r["name"], None))
        for p in r["dirs"]:
            out.setdefault(p, []).append(("dir", r["name"], None))
    for s in data.get("possible", []):
        out.setdefault(s["path"], []).append((s["type"], None, s["info"]))
    return out


def update(script_path: Path, origin: str) -> dict:
    data = extract(script_path)
    if len(data["rootkits"]) < 50:
        raise ValueError(f"only {len(data['rootkits'])} rootkits read: not rkhunter's script?")
    CATALOGUE_DIR.mkdir(parents=True, exist_ok=True)
    CATALOGUE.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    meta = {"from": origin, "rkhunter_version": data["rkhunter_version"],
            "script_sha256": hashlib.sha256(script_path.read_bytes()).hexdigest(),
            "read": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "rootkits": len(data["rootkits"]),
            "files": sum(len(r["files"]) for r in data["rootkits"]), "dirs": sum(len(r["dirs"]) for r in data["rootkits"]),
            "possible": len(data["possible"]), "licence": LICENCE}
    SOURCE.write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    load.cache_clear()
    return meta


def _ubuntu_script(tmp: Path) -> tuple[Path, str]:
    subprocess.run(["apt-get", "download", "rkhunter"], cwd=tmp, check=True, capture_output=True)
    deb = next(tmp.glob("rkhunter_*.deb"))
    subprocess.run(["dpkg-deb", "-x", str(deb), str(tmp / "root")], check=True)
    return tmp / "root" / "usr" / "bin" / "rkhunter", f"{deb.name} (Ubuntu's package)"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Refresh rkhunter's rootkit lists in reference/rkhunter/.")
    ap.add_argument("script", nargs="?", type=Path, help="an rkhunter script (default: Ubuntu's package's)")
    args = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as tmp:
        # a given script is recorded by its file name only: SOURCE.json ships, and a full path names this machine
        script, origin = (args.script, f"{args.script.name} (given)") if args.script else _ubuntu_script(Path(tmp))
        try:
            meta = update(script, origin)
        except (ValueError, OSError) as exc:
            print(f"refused, nothing changed: {exc}", file=sys.stderr)
            return 1
    print(f"{CATALOGUE}: rkhunter {meta['rkhunter_version']}, {meta['rootkits']} rootkits ({meta['files']} files, "
          f"{meta['dirs']} folders), {meta['possible']} possible rootkit paths")
    return 0


if __name__ == "__main__":
    sys.exit(main())
