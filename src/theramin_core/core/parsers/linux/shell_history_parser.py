#!/usr/bin/env python3
"""
shell_history_parser.py: the commands in a Linux system's shell and tool history files, per user.

Files, in each home folder UAC collected (/root, /home/*, passwd's homes): bash (.bash_history and its rotated or
backup copies), zsh (.zsh_history, .zhistory, .histfile), sh/ksh/mksh (.sh_history, .mksh_history), ash
(.ash_history), fish (.local/share/fish/fish_history), and the history of python, mysql, psql, sqlite3, redis-cli,
node and less (.lesshst: search strings). Formats, from the shells' own documentation:
  - bash: one command a line; with HISTTIMEFORMAT set, "#<epoch>" on the line before a command is its time.
  - zsh with EXTENDED_HISTORY: ": <epoch>:<seconds it ran>;<command>"; a command over several lines ends each
    line but its last with "\\".
  - fish: YAML-like "- cmd: <command>" then "  when: <epoch>".
A command with no time of its own has none (timestamp null): the file's modified time, kept in data, is only when
the file was last written. Each record says its line, its order in the file and the file's owner.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Iterator, Optional

from theramin_core.core.parsers.linux.common import homes, iso, mtime, read_text, record, system_path, write

SOURCE_TOOL = "shell_history_parser.py"
FILES = [  # (glob under the home folder, shell or tool, format)
    (".bash_history", "bash", "bash"), (".bash_history~", "bash", "bash"), (".bash_history.*", "bash", "bash"),
    (".zsh_history", "zsh", "zsh"), (".zhistory", "zsh", "zsh"), (".histfile", "zsh", "zsh"),
    (".sh_history", "sh", "bash"), (".mksh_history", "mksh", "bash"), (".ash_history", "ash", "bash"),
    (".local/share/fish/fish_history", "fish", "fish"), (".config/fish/fish_history", "fish", "fish"),
    (".python_history", "python", "plain"), (".mysql_history", "mysql", "plain"), (".psql_history", "psql", "plain"),
    (".sqlite_history", "sqlite3", "plain"), (".rediscli_history", "redis-cli", "plain"),
    (".node_repl_history", "node", "plain"), (".lesshst", "less", "less"),
]
_ZSH = re.compile(r"^: (\d{9,11}):(\d+);(.*)$")


def bash(text: str) -> Iterator[tuple[int, Optional[str], str]]:
    when = None
    for n, line in enumerate(text.splitlines(), 1):
        m = re.fullmatch(r"#(\d{9,11})", line)
        if m:
            when = iso(m[1])
            continue
        if line.strip():
            yield n, when, line
        when = None


def zsh(text: str) -> Iterator[tuple[int, Optional[str], str]]:
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start, line = i + 1, lines[i]
        m = _ZSH.match(line)
        when, cmd = (iso(m[1]), m[3]) if m else (None, line)
        while cmd.endswith("\\") and i + 1 < len(lines):  # a command over several lines
            i += 1
            cmd = cmd[:-1] + "\n" + lines[i]
        if cmd.strip():
            yield start, when, cmd
        i += 1


def fish(text: str) -> Iterator[tuple[int, Optional[str], str]]:
    cmd, when, start = None, None, 0
    for n, line in enumerate(text.splitlines() + ["- cmd: "], 1):
        if line.startswith("- cmd: "):
            if cmd:
                yield start, when, cmd.replace("\\n", "\n").replace("\\\\", "\\")
            cmd, when, start = line[7:], None, n
        elif line.strip().startswith("when:"):
            when = iso(line.split(":", 1)[1].strip())


def plain(text: str) -> Iterator[tuple[int, Optional[str], str]]:
    for n, line in enumerate(text.splitlines(), 1):
        if line.strip() and not line.startswith("_HiStOrY_V2_"):  # libedit's header (sqlite3, some mysql builds)
            yield n, None, line.replace("\\040", " ")


def less(text: str) -> Iterator[tuple[int, Optional[str], str]]:
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith('"'):  # .lesshst: a section's lines start with '"' (search strings, shell commands)
            yield n, None, line[1:]


READERS = {"bash": bash, "zsh": zsh, "fish": fish, "plain": plain, "less": less}


def run(uac_root: Path, computer_name: Optional[str] = None) -> Iterator[dict]:
    for user, home in homes(uac_root):
        for pattern, shell, fmt in FILES:
            for path in sorted(home.glob(pattern)):
                if not path.is_file():
                    continue
                sp = system_path(uac_root, path)
                text = read_text(path)
                file_mtime = mtime(path)
                for order, (line, when, cmd) in enumerate(READERS[fmt](text), 1):
                    yield record(SOURCE_TOOL, f"shell_history:{shell}", {
                        "user": user, "shell": shell, "command": cmd, "file": sp, "line": line, "order": order,
                        "file_modified": file_mtime}, computer_name, sp, when, "Command Run" if when else None,
                        "event", user=user, ecs={"user.name": user},
                        summary=f"{user or '?'} {shell}: {cmd}"[:1000])


def main() -> None:
    ap = argparse.ArgumentParser(description="Shell and tool history from a UAC collection's home folders.")
    ap.add_argument("--uac-root", type=Path, required=True, help="the collection's folder (holding uac.log)")
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--comp-name")
    args = ap.parse_args()
    write(run(args.uac_root, args.comp_name), args.output, Path(sys.argv[0]).name)


if __name__ == "__main__":
    main()
