#!/usr/bin/env python3
r"""
powershell_history_parser.py
===============================
Parses PSReadLine's persisted command history -- every command typed
at an interactive PowerShell prompt (not scripts run non-interactively,
and not commands run via -Command in some configurations; this is
specifically the readline history for interactive sessions). Real,
direct evidence of what an operator actually typed.

FILENAME NOTE, confirmed via official PSReadLine docs before writing
this (not assumed): the file is named $($Host.Name)_history.txt, not
always literally "ConsoleHost_history.txt" -- a normal console session
uses "ConsoleHost", but VS Code's PowerShell extension writes to
"Visual Studio Code Host_history.txt" instead, a genuinely different
file. Confirmed independently via Eric Zimmerman's own KapeFiles
target, which globs *_history.txt rather than hardcoding one filename
-- case_identity.py's detection does the same (see
UserProfile.powershell_history_files), so this parser may receive
files from more than one host.

FORMAT: one command per line, plain text, UTF-8 (Windows PowerShell 5.1+
and PowerShell 7+ both write UTF-8 here -- no encoding ambiguity found
during research, unlike the PCA artifact elsewhere in this project).
No per-line timestamp -- a real, known limitation of this artifact, not
a gap in this parser: the file itself carries no per-command timing,
only its own last-modified time for "most recent activity by this file
as a whole." PSReadLine also filters some sensitive-looking commands
(matching patterns for passwords, tokens, etc.) before ever writing
them -- so an absence of a command here doesn't mean it wasn't run,
just that it wasn't recorded.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Optional

log = logging.getLogger("powershell_history_parser")
SOURCE_TOOL = "powershell_history_parser.py"


def _read_text(path: Path) -> Optional[str]:
    try:
        with path.open("rb") as fh:
            raw = fh.read()
        return raw.decode("utf-8", errors="replace")
    except OSError as exc:
        log.warning("Could not read %s: %s", path, exc)
        return None


def parse_file(
    history_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses a single *_history.txt file. Returns (records, stats);
    never raises."""
    stats = {"ok": False, "commands_found": 0}
    text = _read_text(history_path)
    if text is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(history_path), str(history_path))
    host_name = history_path.name[:-len("_history.txt")] if history_path.name.lower().endswith("_history.txt") else None
    records: list[dict] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        records.append({
            "timestamp": None,
            "timestamp_desc": None,
            "kind": "event",
            "artifact_type": "powershell:history_command",
            "computer_name": computer_name,
            "user": user,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": {"host_name": host_name, "command": line},
        })

    stats["ok"] = True
    stats["commands_found"] = len(records)
    return records, stats


def run(
    history_files: list[Path],
    computer_name: Optional[str] = None,
    user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature
    -- takes the list case_identity.py already resolved per user (one
    file per hosting process), not a directory to search."""
    stats = {"ok": False, "files_found": len(history_files), "files_parsed": 0, "commands_found": 0}
    all_records: list[dict] = []
    for path in history_files:
        records, file_stats = parse_file(path, computer_name=computer_name, user=user, evidence_paths=evidence_paths)
        if file_stats["ok"]:
            stats["ok"] = True
            stats["files_parsed"] += 1
            stats["commands_found"] += file_stats["commands_found"]
            all_records.extend(records)
    return all_records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse PSReadLine PowerShell history files.")
    parser.add_argument("history_files", type=Path, nargs="+")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("--user", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.history_files, computer_name=args.comp_name, user=args.user)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("no history file could be read")
    _summarize(len(records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()
