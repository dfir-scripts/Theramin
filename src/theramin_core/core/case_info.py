"""A case's own information: <case>/case_info.json, written by theramin's option 1 (Create a New Case: it asks for
the case name and a summary, kept as description) and shown at the top of the case summary's Overview. The other
fields are read and kept when a file has them (set with --set, or written by hand).

    th_case_info.py CASE_DIR --get                 one line per field: key, label, hint, value (separated by \\x1f,
                                                   as bash's read merges empty tab-separated fields; in the
                                                   value a new line is \\n, a backslash \\\\, a tab \\t)
    th_case_info.py CASE_DIR --set KEY=VALUE ...   update those fields (the others are kept; VALUE written the same
                                                   way, "" clears it), stamp updated_at


The case's lifecycle (2026-11-18): status (active, closed: the work is done, the case still on this server, archived:
taken out of search, kept here or moved off as a bundle: theramin case archive), owner, the parties given access and since when (beside the case,
with its chain of custody), keep_until (a date) and legal_hold (yes/no). Empty status reads as active. Not asked by
option 1; set with --set, e.g. th_case_info.py /cases/2026-044-acme --set status=closed keep_until=2027-12-31.
The case's folder name is its identity (ClickHouse, the case server and its state know a case by it, and theramin
refuses a second folder of the same name); case_name is only how the summary titles it.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Optional

FILE = "case_info.json"
# (key, label, what to type): in the order asked and shown
FIELDS = [
    ("case_name", "Case name", "as it should appear on the summary"),
    ("case_number", "Case or ticket number", ""),
    ("examiner", "Examiner", "who is working the case"),
    ("organization", "Client or organization", ""),
    ("incident_date", "Incident date", "when it happened or was reported, e.g. 2026-11-01"),
    ("description", "Summary", "what happened, and the scope of the investigation"),
    ("points_of_contact", "Points of contact", "names, roles, phone or email"),
    ("notes", "Notes", ""),
    ("status", "Status", "active, closed or archived"),
    ("owner", "Owner", "who is responsible for the case"),
    ("parties", "Parties with access", "who was given access, and since when"),
    ("keep_until", "Keep until", "retention date, e.g. 2027-12-31"),
    ("legal_hold", "Legal hold", "yes or no"),
    ("archive", "Archive", "where the archived copy is, and when (theramin case archive writes it)"),
]
STATUSES = ("active", "closed", "archived")
KEYS = [k for k, _, _ in FIELDS]
MAX_CHARS = 4000
# Edited in the browser too (the case server's Case card, 2026-12-06). The lifecycle fields stay the menu's: a legal
# hold keeps a case from being deleted, and status and archive record where it went.
EDITABLE = ("case_name", "case_number", "examiner", "organization", "incident_date", "description",
            "points_of_contact", "notes")
# The browser's edits, in the case server's state folder for the case (the service never writes in case folders):
# {key: {"value", "at", "by"}}. An edit made after case_info.json's updated_at wins; any write of case_info.json
# (option 1, option 6's post-processing, the lifecycle commands) takes the edits in first, so the file catches up.
EDITS_FILE = "case_info_edits.json"


def path(case_dir: Path) -> Path:
    return Path(case_dir) / FILE


def read(case_dir: Path) -> dict:
    """The file's fields ({} when there is none or it isn't JSON)."""
    try:
        data = json.loads(path(case_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def default_state(case_dir: Path) -> Path:
    """The case server's state folder for this case (resources.cases_state(): where the service keeps it)."""
    from theramin_core.core.resources import cases_state
    return cases_state() / Path(case_dir).resolve().name


def read_edits(state_dir: Optional[Path]) -> dict:
    """The browser's edits kept in state_dir ({} when none, or unreadable)."""
    if state_dir is None:
        return {}
    try:
        data = json.loads((Path(state_dir) / EDITS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: e for k, e in data.items() if k in EDITABLE and isinstance(e, dict)} if isinstance(data, dict) else {}


def merged(case_dir: Path, state_dir: Optional[Path] = None) -> dict:
    """case_info.json with the browser's edits made after its updated_at."""
    data = read(case_dir)
    since = str(data.get("updated_at") or "")
    for k, e in read_edits(state_dir).items():
        if str(e.get("at") or "") > since:
            v = str(e.get("value") or "").strip()
            if v:
                data[k] = v
            else:
                data.pop(k, None)
    return data


def save_edits(state_dir: Path, values: dict, by: Optional[str] = None) -> dict:
    """The browser's edit of these fields (EDITABLE only; each cut at MAX_CHARS; "" clears it), kept in state_dir with
    when and by whom. Returns the edits kept."""
    bad = sorted(set(values) - set(EDITABLE))
    if bad:
        raise ValueError(f"not editable here: {', '.join(bad)} (option 1 in theramin edits the case's lifecycle)")
    state_dir = Path(state_dir)
    edits = read_edits(state_dir)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for k, v in values.items():
        edits[k] = {"value": str(v if v is not None else "").strip()[:MAX_CHARS], "at": now, "by": by}
    state_dir.mkdir(parents=True, exist_ok=True)
    target = state_dir / EDITS_FILE
    tmp = target.with_name(target.name + ".new")
    tmp.write_text(json.dumps(edits, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return edits


def pending(case_dir: Path, state_dir: Optional[Path] = None) -> list[str]:
    """The fields whose browser edit isn't in case_info.json yet."""
    state_dir = default_state(case_dir) if state_dir is None else state_dir
    data, now = read(case_dir), merged(case_dir, state_dir)
    return [k for k in EDITABLE if str(data.get(k) or "") != str(now.get(k) or "")]


def fold_edits(case_dir: Path, state_dir: Optional[Path] = None) -> list[str]:
    """Writes the browser's pending edits into case_info.json (post-processing does, so the menu, exports and
    bundles see them). Returns the fields written."""
    keys = pending(case_dir, state_dir)
    if keys:
        write(case_dir, {}, state_dir)
    return keys


def for_summary(case_dir: Path, state_dir: Optional[Path] = None) -> dict:
    """{"fields": [[label, value]] for the fields filled in, "created_at", "updated_at"}, or {} when nothing is.
    With state_dir, the browser's edits not yet in the file are shown too."""
    data = merged(case_dir, state_dir)
    fields = [[label, str(data[k]).strip()] for k, label, _ in FIELDS if data.get(k) not in (None, "") and str(data[k]).strip()]
    if not fields:
        return {}
    return {"fields": fields, "created_at": data.get("created_at"),
            "updated_at": data.get("updated_at")}


def _check(key: str, value: str) -> str:
    """A lifecycle field's value as kept (lower case for the choices), or ValueError saying what it takes."""
    if key == "status":
        if value.lower() not in STATUSES:
            raise ValueError(f"status {value!r}: one of {', '.join(STATUSES)}")
        return value.lower()
    if key == "legal_hold":
        if value.lower() not in ("yes", "no"):
            raise ValueError(f"legal_hold {value!r}: yes or no")
        return value.lower()
    if key == "keep_until":
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) or not _real_date(value):
            raise ValueError(f"keep_until {value!r}: a date, YYYY-MM-DD")
    return value


def _real_date(value: str) -> bool:
    import datetime
    try:
        datetime.date.fromisoformat(value)
        return True
    except ValueError:
        return False


def status(case_dir: Path) -> str:
    """The case's status: the file's, else active."""
    return read(case_dir).get("status") or "active"


def write(case_dir: Path, values: dict, state_dir: Optional[Path] = None) -> dict:
    """values (known keys only, each cut at MAX_CHARS; "" clears a field) merged into the file, written whole via a
    temporary file, with the browser's edits not yet in it (state_dir, default the case server's) taken in first, so
    a write never drops one. Returns the new contents."""
    unknown = sorted(set(values) - set(KEYS))
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(unknown)} (known: {', '.join(KEYS)})")
    data = merged(case_dir, default_state(case_dir) if state_dir is None else state_dir)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    data.setdefault("created_at", now)
    checked = {}
    for k, v in values.items():
        v = (v or "").strip()[:MAX_CHARS]
        checked[k] = _check(k, v) if v else v   # every value checked before anything is written
    for k, v in checked.items():
        if v:
            data[k] = v
        else:
            data.pop(k, None)
    data["updated_at"] = now
    ordered = {k: data[k] for k in KEYS if k in data}
    ordered.update({k: v for k, v in data.items() if k not in ordered})
    target = path(case_dir)
    tmp = target.with_name(target.name + ".new")
    tmp.write_text(json.dumps(ordered, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return ordered


def _escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "")


def _unescape(v: str) -> str:
    """_escape's inverse: \\n, \\t, \\\\; any other backslash stays as typed (C:\\Users)."""
    out, i = [], 0
    while i < len(v):
        if v[i] == "\\" and i + 1 < len(v) and v[i + 1] in "nt\\":
            out.append({"n": "\n", "t": "\t", "\\": "\\"}[v[i + 1]])
            i += 2
        else:
            out.append(v[i])
            i += 1
    return "".join(out)


def main() -> None:
    p = argparse.ArgumentParser(description="Read or update a case's case_info.json (the summary's Overview shows it).")
    p.add_argument("case_dir", type=Path)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--get", action="store_true", help="key, label, hint, value per field, separated by \\x1f")
    g.add_argument("--set", nargs="+", metavar="KEY=VALUE", help=f"fields: {', '.join(KEYS)}")
    args = p.parse_args()
    if not args.case_dir.is_dir():
        sys.exit(f"Not a folder: {args.case_dir}")
    if args.get:
        data = merged(args.case_dir, default_state(args.case_dir))
        if not data.get("case_name"):
            data["case_name"] = args.case_dir.resolve().name
        for k, label, hint in FIELDS:
            print("\x1f".join((k, label, hint, _escape(str(data.get(k) or "")))))
        return
    values = {}
    for item in args.set:
        key, sep, value = item.partition("=")
        if not sep:
            p.error(f"not KEY=VALUE: {item}")
        values[key] = _unescape(value)
    try:
        write(args.case_dir, values)
    except (ValueError, OSError) as exc:
        sys.exit(f"th_case_info.py: {exc}")
    print(f"case information saved: {path(args.case_dir)}")


if __name__ == "__main__":
    main()
