"""
mft_browse.py -- a folder listing of one host's parsed $MFT, for the case server's File system page (/fs).

Reads the host's DuckDB file (mft_entry records, as mft_parser.py wrote them): the entries directly in a folder, or
every entry below it, with their $STANDARD_INFORMATION and $FILE_NAME times, size, entry number and deleted flag.

- Paths are the parser's full_path ("Users/x/a.exe", "/" between parts), matched ignoring case as Windows does.
- A folder is listed from the paths below it, not from its own entry, so a folder whose entry is gone (deleted and
  reused) still appears, as "no entry". Entries whose parent couldn't be resolved are under [Unknown], as the
  parser names them.
- The Windows volume's records have no data.volume; another volume's (D:, E:) carry it, with entry numbers of their
  own: each volume is its own tree.
- Entries whose name couldn't be read are named "[UNKNOWN]" by the parser, at the top (760 on one Windows 10 VM):
  kept out of the root's listing and counted (noname=True lists them).
- Extension records (data.extension_of) and entries with no $STANDARD_INFORMATION are left out, as the /file
  pivot does. A hard link is listed under its full_path only (its other names are in the record).
- "$SI before $FN" (a filter, not a mark on each row): $SI created earlier than $FN created. Windows sets both when
  a file is created; setting a file's times afterwards (SetFileTime: timestomping, but also installers, archive
  extractors, copies that keep times) changes only $SI. It matched 57-66% of the files on three real hosts, nearly
  all Windows' and installers' own, so it narrows a folder, it doesn't find anything on its own. The usual sharper
  test, an $SI time with no fraction of a second, can't be made here: mft_parser.py writes whole seconds.
Every value is a bound parameter.
"""
from __future__ import annotations

from typing import Any, Optional

FOLDER_LIMIT = 10000   # entries shown directly in one folder (WinSxS holds ~15,000 on a Windows 10 system)
BELOW_LIMIT = 5000     # entries shown by "this folder and below"
SORTS = {
    "name": "is_dir desc, lower(name), path",
    "size": "size desc nulls last, lower(name)",
    "si_created": "si_created desc nulls last, lower(name)",
    "si_modified": "si_modified desc nulls last, lower(name)",
    "si_changed": "si_changed desc nulls last, lower(name)",
    "fn_created": "fn_created desc nulls last, lower(name)",
}

_J = "json_extract_string(data['{0}'], '$')"
_TS = "try_cast(" + _J + " as timestamp)"

# One host's entries on one volume, with path below the folder ($prefix: "" for the root, else "users/x/", lower case)
_ENTRIES = (
    "select doc_id, " + _J.format("full_path") + " as path, "
    "try_cast(" + _J.format("entry_id") + " as bigint) as entry, try_cast(" + _J.format("sequence") + " as bigint) as sequence, "
    + _J.format("is_directory") + " = 'true' as is_dir, " + _J.format("is_deleted") + " = 'true' as deleted, "
    "try_cast(" + _J.format("file_size") + " as bigint) as size, "
    + _TS.format("si_created") + " as si_created, " + _TS.format("si_modified") + " as si_modified, "
    + _TS.format("si_accessed") + " as si_accessed, " + _TS.format("si_mft_modified") + " as si_changed, "
    + _TS.format("fn_created") + " as fn_created, " + _TS.format("fn_modified") + " as fn_modified, "
    "json_array_length(data['ads']) as ads "
    "from records where artifact_type = 'mft_entry' and coalesce(computer_name, $fallback) = $host "
    "and coalesce(" + _J.format("volume") + ", '') = $volume "
    "and " + _J.format("extension_of") + " is null and " + _J.format("si_created") + " is not null "
    "and " + _J.format("full_path") + " is not null and " + _J.format("full_path") + " <> '.'"
)
_BELOW = (
    "with m as (" + _ENTRIES + "), "
    "b as (select *, substr(path, $plen + 1) as rest from m where starts_with(lower(path), $prefix) and length(path) > $plen) "
)
_FLAGGED = "si_created < fn_created"
_FLAG = f"coalesce({_FLAGGED}, false) as si_before_fn"


def volumes(con: Any, host: str, fallback: str) -> list[tuple[str, int]]:
    """[(volume, entries)]: "" for the Windows volume first, then D:, E: ..."""
    rows = con.execute(
        "select coalesce(" + _J.format("volume") + ", '') as v, count(*) from records where artifact_type = 'mft_entry' "
        "and coalesce(computer_name, $fallback) = $host group by 1 order by v", {"host": host, "fallback": fallback}
    ).fetchall()
    return [(v, n) for v, n in rows]


def folder_key(path: str) -> str:
    """A folder as typed or linked ("C:\\Users\\x", "/Users/x/", "users/x") -> the parser's form without a drive or
    slashes at either end ("Users/x"); case kept."""
    p = (path or "").strip().strip('"').replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        p = p[2:]
    return "/".join(x for x in p.split("/") if x and x != ".")


NONAME = "[UNKNOWN]"


def listing(con: Any, host: str, fallback: str, volume: str = "", folder: str = "", below: bool = False,
            text: str = "", hide_deleted: bool = False, flagged: bool = False, sort: str = "name",
            noname: bool = False) -> dict:
    """{"entries": [dict], "more": bool, "subfolders": {lower name: (name, entries below)}, "implied": [name],
    "noname": entries named [UNKNOWN] (counted at the root)}. entries: the folder's own entries (below=False) or every
    entry below it (below=True), each with "name" (the part below the folder: one name, or a relative path),
    "si_before_fn" and the columns of _ENTRIES; noname=True: the [UNKNOWN] entries instead."""
    folder = "" if noname else folder_key(folder)
    prefix = (folder.lower() + "/") if folder else ""
    params = {"host": host, "fallback": fallback, "volume": volume, "prefix": prefix, "plen": len(prefix)}
    where = ["true"] if below else ["not contains(rest, '/')"]
    if noname:
        where.append(f"rest = '{NONAME}'")
    elif not folder:
        where.append(f"rest <> '{NONAME}'")
    if text:
        where.append("contains(lower(rest), $text)")
        params["text"] = text.lower()
    if hide_deleted:
        where.append("not deleted")
    if flagged:
        where.append(_FLAGGED)
    limit = BELOW_LIMIT if below else FOLDER_LIMIT
    cur = con.execute(
        _BELOW + f"select *, rest as name, {_FLAG} from b where {' and '.join(where)} "
        f"order by {SORTS.get(sort, SORTS['name'])} limit {limit + 1}", params)
    cols = [d[0] for d in cur.description]
    rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    more = len(rows) > limit
    rows = rows[:limit]
    subfolders: dict[str, tuple[str, int]] = {}
    implied: list[str] = []
    unnamed = 0
    if not below and not noname:
        sub_params = {k: v for k, v in params.items() if k != "text"}
        # each subfolder's entries below it, and whether it has an entry of its own here (not limited by the listing)
        for low, name, n, has_entry in con.execute(
                _BELOW + ", s as (select lower(split_part(rest, '/', 1)) as low, min(split_part(rest, '/', 1)) as name, "
                "count(*) as n from b where contains(rest, '/')" + (" and not deleted" if hide_deleted else "") +
                " group by 1), d as (select distinct lower(rest) as low from b where is_dir and not contains(rest, '/')) "
                "select s.low, s.name, s.n, d.low is not null from s left join d using (low)", sub_params).fetchall():
            subfolders[low] = (name, n)
            if not has_entry and (not text or text.lower() in low) and not flagged:
                implied.append(name)
        implied.sort(key=str.lower)
        if not folder:
            unnamed = con.execute(_BELOW + f"select count(*) from b where rest = '{NONAME}'"
                                  + (" and not deleted" if hide_deleted else ""), sub_params).fetchone()[0]
    return {"entries": rows, "more": more, "subfolders": subfolders, "implied": implied, "noname": unnamed}
