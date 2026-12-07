#!/usr/bin/env python3
"""The LOLBAS catalogue (lolbas-project.github.io, GPL-3.0): Windows binaries, libraries and scripts that can be used
to download, run, hide or bypass, with where Windows keeps them. Kept in reference/lolbas/ (lolbas.json as fetched,
SOURCE.json: where from, when, its SHA-256 and the LOLBAS project's commit then), so it works with no network.

Used by the case summary's "LOLBAS binaries" page (case_report/lolbas.py) and its saved query
(reference/queries/lolbas_binaries.sql, whose list of file names this module writes).

Refresh: scripts/update_lolbas.sh [FILE] (fetches https://lolbas-project.github.io/api/lolbas.json, or reads FILE),
then reinstall the package. Standard library only (the summary's kept parts are keyed on the code it imports).

expected(entry, path): is the path one of the catalogue's Full_Path locations? Compared case-insensitively, sysnative
read as system32, a <placeholder> matching within its folder name, and version folders (4.18.2205.7-0, v4.0.30319)
and package versions (Microsoft.WindowsTerminal_1.16.10261.0_x64__...) left out on both sides -- the catalogue lists
Defender with one build's folder and Edge without its version folder. None when the catalogue gives no location
("no default") or the path has no folder.
"""
from __future__ import annotations

import argparse
import fnmatch
import functools
import hashlib
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOGUE_DIR = HERE / "reference" / "lolbas"
CATALOGUE = CATALOGUE_DIR / "lolbas.json"
SOURCE = CATALOGUE_DIR / "SOURCE.json"
QUERY = HERE / "reference" / "queries" / "lolbas_binaries.sql"
URL = "https://lolbas-project.github.io/api/lolbas.json"
COMMIT_URL = "https://api.github.com/repos/LOLBAS-Project/LOLBAS/commits/master"
NAMES_BEGIN = "    -- lolbas names: written by scripts/update_lolbas.sh from reference/lolbas/lolbas.json, not by hand"
NAMES_END = "    -- lolbas names end"

_VERSION_SEGMENT = re.compile(r"^v?\d+(\.\d+)+([-_.][0-9a-z]+)*$")    # 4.18.2205.7-0, v4.0.30319, 10.0.19041.1
_PACKAGE_VERSION = re.compile(r"_\d+(\.\d+)+_")                       # name_1.16.10261.0_x64__publisher
_PLACEHOLDER = re.compile(r"<[^<>\\]*>")


@functools.lru_cache(maxsize=1)
def load() -> tuple:
    """The catalogue's entries (empty when the file is missing or unreadable)."""
    try:
        data = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    return tuple(e for e in data if isinstance(e, dict) and e.get("Name"))


def source() -> dict:
    """Where the catalogue came from (SOURCE.json), {} when unknown."""
    try:
        return json.loads(SOURCE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _unique(values) -> list:
    out: list = []
    for v in values:
        v = (v or "").strip()
        if v and v not in out:
            out.append(v)
    return out


def summary(e: dict) -> dict:
    """An entry's fields the summary shows: name, kind (Binaries, OtherMSBinaries, Libraries, Scripts), description,
    categories, MITRE IDs, privileges, use cases, its page, Sigma rules, and the locations it lists."""
    commands = e.get("Commands") or []
    url = e.get("url") or ""
    kind = url.split("/lolbas/", 1)[1].split("/", 1)[0] if "/lolbas/" in url else ""
    return {"name": e["Name"], "kind": kind, "description": (e.get("Description") or "").strip(),
            "categories": _unique(c.get("Category") for c in commands),
            "mitre": _unique(c.get("MitreID") for c in commands),
            "privileges": _unique(c.get("Privileges") for c in commands),
            "use_cases": _unique(c.get("Usecase") for c in commands),
            "url": url, "sigma": _unique(d.get("Sigma") for d in e.get("Detection") or [] if isinstance(d, dict)),
            "full_paths": _unique(p.get("Path") for p in e.get("Full_Path") or [] if isinstance(p, dict))}


@functools.lru_cache(maxsize=1)
def by_file() -> dict:
    """{file name, lower case: summary(entry)}."""
    return {e["Name"].lower(): summary(e) for e in load()}


def names() -> list[str]:
    """Every file name the catalogue lists, lower case, sorted."""
    return sorted(by_file())


def _segments(path: str) -> list[str]:
    p = path.strip().replace("/", "\\").lower()
    p = re.sub(r"^(\\\\\?\\|\\\?\?\\)", "", p)
    out = []
    for seg in p.split("\\"):
        if not seg or _VERSION_SEGMENT.match(seg):
            continue
        seg = _PACKAGE_VERSION.sub("_", seg)
        out.append("system32" if seg == "sysnative" else seg)
    return out


def _pattern_segments(path: str) -> list[str]:
    segs = []
    for seg in _segments(path):
        # a placeholder matches within the folder name; the rest is literal (fnmatch's [ and ? escaped)
        parts = _PLACEHOLDER.split(seg)
        segs.append("*".join(re.sub(r"([\[\]?*])", r"[\1]", x) for x in parts))
    return segs


def expected(entry: dict, path: str):
    """True when the path is one of the entry's listed locations, False when it isn't, None when that can't be said
    (no location listed, or the path is only a file name)."""
    listed = [p for p in entry.get("full_paths") or [] if re.match(r"^[a-z]:\\", p, re.I)]
    if not listed or not re.match(r"^[a-z]:\\", path or "", re.I):
        return None
    have = _segments(path)
    for p in listed:
        want = _pattern_segments(p)
        if len(want) == len(have) and all(fnmatch.fnmatchcase(h, w) for h, w in zip(have, want)):
            return True
    return False


# ---------------------------------------------------------------------------
# Refreshing the catalogue (scripts/update_lolbas.sh)

def names_block(file_names: list[str]) -> str:
    """The SQL list of file names, eight a line, between the markers."""
    lines = [NAMES_BEGIN]
    for i in range(0, len(file_names), 8):
        chunk = file_names[i:i + 8]
        last = i + 8 >= len(file_names)
        lines.append("    " + ", ".join("'" + n.replace("'", "''") + "'" for n in chunk) + ("" if last else ","))
    lines.append(NAMES_END)
    return "\n".join(lines)


def rewrite_query(sql: str, file_names: list[str]) -> str:
    start, end = sql.index(NAMES_BEGIN), sql.index(NAMES_END) + len(NAMES_END)
    return sql[:start] + names_block(file_names) + sql[end:]


def query_names(sql: str) -> list[str]:
    """The file names written between the markers of the saved query's text."""
    block = sql[sql.index(NAMES_BEGIN) + len(NAMES_BEGIN):sql.index(NAMES_END)]
    return [n.replace("''", "'") for n in re.findall(r"'((?:[^']|'')*)'", block)]


def _validate(raw: bytes) -> list:
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, list) or len(data) < 100:
        raise ValueError(f"not the LOLBAS catalogue: {type(data).__name__} of {len(data) if hasattr(data, '__len__') else '?'}")
    for e in data:
        if not isinstance(e, dict) or not isinstance(e.get("Name"), str) or not re.fullmatch(r"[\w .+-]+\.[A-Za-z0-9]+", e["Name"]):
            raise ValueError(f"an entry without a usable Name: {str(e)[:120]}")
    return data


def update(raw: bytes, origin: str, commit: str | None) -> dict:
    data = _validate(raw)
    CATALOGUE_DIR.mkdir(parents=True, exist_ok=True)
    CATALOGUE.write_bytes(raw)
    meta = {"url": origin, "fetched": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sha256": hashlib.sha256(raw).hexdigest(), "entries": len(data), "lolbas_commit": commit,
            "licence": "GPL-3.0 (https://github.com/LOLBAS-Project/LOLBAS/blob/master/LICENSE)"}
    SOURCE.write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    QUERY.write_text(rewrite_query(QUERY.read_text(encoding="utf-8"), sorted({e["Name"].lower() for e in data})),
                     encoding="utf-8")
    load.cache_clear()
    by_file.cache_clear()
    return meta


def _fetch(url: str, accept: str = "*/*") -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "theramin-lolbas-update", "Accept": accept})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Refresh the LOLBAS catalogue in reference/lolbas/ and the "
                                             "lolbas_binaries saved query's list of names.")
    ap.add_argument("file", nargs="?", help="a lolbas.json already downloaded (default: fetch " + URL + ")")
    args = ap.parse_args(argv)
    commit = None
    if args.file:
        raw, origin = Path(args.file).read_bytes(), args.file
    else:
        raw, origin = _fetch(URL), URL
        try:
            commit = json.loads(_fetch(COMMIT_URL, "application/vnd.github+json"))["sha"]
        except Exception as exc:  # noqa: BLE001 -- the commit is a note, not needed
            print(f"note: the LOLBAS project's commit wasn't read ({exc})", file=sys.stderr)
    try:
        meta = update(raw, origin, commit)
    except (ValueError, UnicodeDecodeError) as exc:
        print(f"refused, nothing changed: {exc}", file=sys.stderr)
        return 1
    print(f"{CATALOGUE}: {meta['entries']} entries, SHA-256 {meta['sha256']}" +
          (f", LOLBAS commit {commit[:12]}" if commit else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
