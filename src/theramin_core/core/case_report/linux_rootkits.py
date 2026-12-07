"""rkhunter's known rootkit files and folders (rkhunter_catalogue.py) in a Linux host's bodyfile, for Files worth a look
and Start here.

rkhunter's default mode: a listed file is found when it is a regular file there (test -f), a listed folder when it is
a folder (test -d). Its two lists: each known rootkit's files and folders (red), and its "possible rootkit" paths,
each with what rkhunter says it is (amber, as rkhunter warns on both). The bodyfile is a collection's every file, so
an offline (image) collection is read as rkhunter would read the system; rkhunter's kernel symbol checks need
/proc/kallsyms, which a collection doesn't hold.
"""
from __future__ import annotations

from theramin_core.core import rkhunter_catalogue as cat


def _s(field: str) -> str:
    return f"json_extract_string(data['{field}'], '$')"


def read_rootkits(con, comp: str) -> list[dict]:
    listed = cat.by_path()
    if not listed:
        return []
    con.execute("create or replace temp table th_rkpaths (path varchar)")
    try:
        con.executemany("insert into th_rkpaths values (?)", [[p] for p in listed])
        rows = con.execute(
            f"select {_s('path')}, {_s('mode')}, {_s('owner')}, try_cast({_s('size')} as bigint), {_s('modified')}, "
            f"{_s('changed')}, {_s('born')}, doc_id from records r join th_rkpaths k on k.path = {_s('path')} "
            "where computer_name = ? and artifact_type = 'linux:file'", [comp]).fetchall()
    finally:
        con.execute("drop table if exists th_rkpaths")
    out = []
    for path, mode, owner, size, modified, changed, born, doc in rows:
        kind = "file" if (mode or "").startswith("-") else "dir" if (mode or "").startswith("d") else None
        hits = [(k, rk, what) for k, rk, what in listed.get(path, []) if k == kind]
        if not hits:
            continue
        rootkits = sorted({rk for _, rk, _ in hits if rk})
        whats = sorted({w for _, rk, w in hits if not rk and w})
        out.append({"path": path, "kind": kind, "rootkits": rootkits, "what": whats, "mode": mode, "owner": owner, "size": size,
                    "modified": modified, "changed": changed, "born": born, "level": "bad" if rootkits else "warn", "_doc": doc})
    out.sort(key=lambda r: (r["level"] != "bad", r["path"]))
    return out


__all__ = ["read_rootkits"]
