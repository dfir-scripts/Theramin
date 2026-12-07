#!/usr/bin/env python3
r"""
yarp_hive_flush.py
====================
Replays a registry hive's transaction log(s) (.LOG/.LOG1/.LOG2) into the
base hive file, producing a "flushed"/recovered copy with whatever data
Windows had written but not yet checkpointed at acquisition time.

CONFIRMED REAL, not a theoretical concern: run against a genuine Windows
11 KAPE acquisition, SYSTEM/SOFTWARE/SECURITY all had live uncommitted
transactions (dissect.regf's own dirty-hive/sequence-number check
confirmed it), and yarp's recover_auto() successfully replayed them --
e.g. SYSTEM's BAM data went from unreadable-as-current to correct after
replay. Neither python-registry nor dissect.regf (this project's two
normal registry libraries) does this at all; both just parse the base
file as-is.

GPL-3.0 ISOLATION, deliberate: this script's only dependency is `yarp`
(https://github.com/msuhanov/yarp), which is GPL-3.0 licensed. This
project has no stated license yet, so importing yarp directly into the
main app process would make a real licensing decision by accident. This
script is therefore designed to run ONLY as an external subprocess,
inside its own separate virtualenv (see install.sh --with-hive-recovery
/ install.ps1 -WithHiveRecovery), invoked via `python yarp_hive_flush.py
...` -- never `import`ed by theramin_core or anything else (theramin runs it as a subprocess in /opt/yarp_venv)
in the main app. Do not add `from yarp import ...` anywhere outside this
one file.

REFERENCE: adapted from dfir-scripts/4n6_misc's registryFlush.py (a
script already used and trusted in an earlier version of this project),
which itself is a thin CLI around yarp's own Registry.RegistryHive
.recover_auto() / .save_recovered_hive() -- the same real, verified
implementation, not a reimplementation of the transaction-log format
from a secondary source.

Prints a single JSON object to stdout and nothing else (so the calling
process -- hive_recovery.py -- can parse it cleanly); all progress/debug
text goes to stderr.

--compare-with OTHER (theramin: OTHER is rla's replay of the same hive)
adds a "comparison" object: keys only in one hive, and keys whose
last-write time or values differ, walked with yarp in both.

--delta-out FILE (theramin's replay step) appends, when the logs held new
data, a record for each key and value the replay added, deleted or changed
(registry_replay:key / registry_replay:value), and adds a "delta" object of
counts. Only the key nodes in the pages the replay rewrote are compared (see
_changed_nodes); checked against walking every key of both hives on 16 real
dirty hives, the same records.
"""
from __future__ import annotations

import argparse
import filecmp
import json
import shutil
from pathlib import Path
import sys


def _walk(path: str) -> dict:
    from yarp import Registry

    keys: dict = {}
    with open(path, "rb") as fh:
        hive = Registry.RegistryHive(fh)
        stack = [(hive.root_key(), "")]
        while stack:
            key, key_path = stack.pop()
            values = []
            for value in key.values():
                try:
                    values.append((value.name(), value.type_raw(), value.data_raw()))
                except Exception as exc:  # noqa: BLE001 -- a bad value is a difference, not a crash
                    values.append((value.name(), None, repr(exc)))
            keys[key_path] = (key.last_written_timestamp(), sorted(values, key=lambda v: (v[0], v[1] or 0)))
            for subkey in key.subkeys():
                stack.append((subkey, f"{key_path}\\{subkey.name()}"))
    return keys


def _compare(path: str, other: str) -> dict:
    try:
        if filecmp.cmp(path, other, shallow=False):
            return {"same": True, "identical_files": True}
        mine, theirs = _walk(path), _walk(other)
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}
    only_here = sorted(set(mine) - set(theirs))
    only_there = sorted(set(theirs) - set(mine))
    both = sorted(set(mine) & set(theirs))
    time_differs = [k for k in both if mine[k][0] != theirs[k][0]]
    values_differ = [k for k in both if mine[k][1] != theirs[k][1]]
    examples = [{"key": k or "(root)", "here": str(mine[k][0]), "other": str(theirs[k][0])} for k in time_differs[:5]]
    examples += [{"key": k or "(root)", "values_differ": True} for k in values_differ[:5]]
    examples += [{"key": k, "only_here": True} for k in only_here[:5]] + [{"key": k, "only_other": True} for k in only_there[:5]]
    return {"same": not (only_here or only_there or time_differs or values_differ), "keys": len(mine),
            "keys_only_here": len(only_here), "keys_only_other": len(only_there),
            "time_differs": len(time_differs), "values_differ": len(values_differ), "examples": examples}


# --delta-out: what the replay changed, as theramin records (one JSON object a line, appended). Only for a hive whose
# logs held new data: otherwise the replayed copy is the hive itself.
DELTA_SOURCE_TOOL = "yarp_hive_flush.py"
MAX_STRING = 4096       # characters of a string value kept
MAX_DATA_BYTES = 4096   # bytes of binary data kept (as hex)
MAX_DELTA_RECORDS = 50000  # per hive: a hive the logs rewrote wholesale is counted, not listed past this


def _iso(ts) -> str | None:
    if ts is None:
        return None
    try:
        return ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (ValueError, AttributeError):
        return None


def _safe(fn, default=None):
    try:
        return fn()
    except Exception:  # noqa: BLE001 -- a damaged cell is reported as missing, never a crash
        return default


def _value_sig(value) -> tuple:
    return (_safe(value.name, ""), _safe(value.type_raw), _safe(value.data_raw))


def _entry(key, path: str) -> tuple:
    """(key path, last write, hash of its values, the key)."""
    import hashlib

    h = hashlib.sha1()
    for sig in sorted((_value_sig(v) for v in _safe(lambda: list(key.values()), [])),
                      key=lambda s: (s[0].lower(), s[1] or 0)):
        h.update(repr(sig).encode("utf-8", "surrogatepass"))
    return (path, _safe(key.last_written_timestamp), h.hexdigest(), key)


def _index(hive) -> dict:
    """{lower-case key path: _entry} for every key, root as ""."""
    keys: dict = {}
    stack = [(hive.root_key(), "")]
    while stack:
        key, path = stack.pop()
        keys[path.lower()] = _entry(key, path)
        for sub in _safe(lambda: list(key.subkeys()), []):
            name = _safe(sub.name)
            if name is not None:
                stack.append((sub, f"{path}\\{name}" if path else name))
    return keys


PAGE = 4096
BASE_BLOCK = 4096


def _changed_pages(a: str, b: str) -> set[int] | None:
    """The 4 KB pages past the base block that differ between two files (a page only one has differs), or None when
    the files can't be read."""
    pages: set[int] = set()
    try:
        with open(a, "rb") as fa, open(b, "rb") as fb:
            fa.seek(BASE_BLOCK)
            fb.seek(BASE_BLOCK)
            n = 0
            while True:
                x, y = fa.read(PAGE * 256), fb.read(PAGE * 256)
                if not x and not y:
                    return pages
                if x != y:
                    for i in range(0, max(len(x), len(y)), PAGE):
                        if x[i:i + PAGE] != y[i:i + PAGE]:
                            pages.add(n + i // PAGE)
                n += 256
    except OSError:
        return None


def _key_cells(path: str, pages: set[int]) -> list[int] | None:
    """The cell offsets (relative to the first hive bin, as the hive's own pointers are) of the allocated key nodes
    ("nk") that start or end in one of `pages`, found by walking the file's hive bins and their cells. None when the
    bins don't parse (the caller then compares every key)."""
    import struct

    found: list[int] = []
    with open(path, "rb") as f:
        data = f.read()
    off = BASE_BLOCK
    while off + 32 <= len(data):
        if data[off:off + 4] != b"hbin":
            return None if off == BASE_BLOCK else found  # past the last bin: data the hive's length leaves out
        size = struct.unpack_from("<I", data, off + 8)[0]
        if size < PAGE or size % PAGE or off + size > len(data):
            return None
        first, last = (off - BASE_BLOCK) // PAGE, (off + size - BASE_BLOCK - 1) // PAGE
        if any(p in pages for p in range(first, last + 1)):
            cell = off + 32
            while cell + 8 <= off + size:
                csize = struct.unpack_from("<i", data, cell)[0]
                length = abs(csize)
                if length < 8 or length % 8 or cell + length > off + size:
                    break  # a damaged bin: the rest of it can't be followed
                if csize < 0 and data[cell + 4:cell + 6] == b"nk":
                    if (cell - BASE_BLOCK) // PAGE in pages or (cell + length - 1 - BASE_BLOCK) // PAGE in pages:
                        found.append(cell - BASE_BLOCK)
                cell += length
        off += size
    return found


def _changed_nodes(dirty_path: str, replayed_path: str, dirty, replayed) -> tuple[dict, dict] | None:
    """The keys the replay can have changed, as {lower-case path: key} for the hive as on disk and after replay: every
    key node in a page the replay rewrote, in either file.

    Replaying writes the logged pages over the hive and leaves the rest as it was, and Windows rewrites a key's own
    node whenever it changes the key: setting or deleting a value updates its last-write time, adding or deleting a
    subkey updates the parent's subkey count and last write, a new key is a new node, a deleted key's node is freed
    (its cell size changes sign). So a key whose node lies in an unchanged page is the same in both files, and only
    the nodes in changed pages need comparing. None when that can't be worked out; the caller then compares all."""
    from yarp import Registry

    pages = _changed_pages(dirty_path, replayed_path)
    if pages is None:
        return None
    sides = []
    for path, hive in ((dirty_path, dirty), (replayed_path, replayed)):
        cells = _key_cells(path, pages)
        if cells is None:
            return None
        rf, nodes = hive.registry_file, {}
        for rel in cells:
            try:
                key = Registry.RegistryKey(rf, rf.get_cell(rel), None, rel, True, True)
                nodes[key.path().lower()] = key
            except Exception:  # noqa: BLE001 -- a node whose parent chain doesn't resolve: compare everything
                return None
        sides.append(nodes)
    return sides[0], sides[1]


def _value_text(value) -> dict:
    """A value's type and data as the records show them: text and numbers as they are, binary as hex (both cut)."""
    out = {"type": _safe(value.type_str)}
    try:
        data = value.data()
    except Exception:  # noqa: BLE001 -- undecodable: its raw bytes
        data = _safe(value.data_raw)
    if isinstance(data, str):
        data = data.rstrip("\x00")
        if len(data) > MAX_STRING:
            data, out["truncated"] = data[:MAX_STRING], True
    elif isinstance(data, list):
        data = [s.rstrip("\x00") if isinstance(s, str) else s for s in data]
    elif isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_DATA_BYTES:
            out["truncated"] = True
        data, out["encoding"] = bytes(data[:MAX_DATA_BYTES]).hex(), "hex"
    out["data"] = data
    return out


def _values(key) -> dict:
    return {(_safe(v.name, "") or "").lower(): v for v in _safe(lambda: list(key.values()), [])} if key else {}


def delta(dirty_path: str, replayed_path: str, base: dict, label: str,
          full_walk: bool = False) -> tuple[list[dict], dict]:
    """The keys and values that differ between the hive as on disk and after its logs were replayed: a key added,
    deleted or changed (its last write or its values), and each value added, deleted or changed, with both last-write
    times. ({records}, {counts})."""
    from yarp import Registry

    with open(dirty_path, "rb") as fd, open(replayed_path, "rb") as fr:
        dirty, replayed = Registry.RegistryHive(fd), Registry.RegistryHive(fr)
        nodes = None if full_walk else _changed_nodes(dirty_path, replayed_path, dirty, replayed)
        if nodes is None:
            before, after = _index(dirty), _index(replayed)
        else:
            # a node in a changed page on one side only: the other side's key of that path, if any, looked up
            before = {low: _entry(k, _safe(k.path, low)) for low, k in nodes[0].items()}
            after = {low: _entry(k, _safe(k.path, low)) for low, k in nodes[1].items()}
            for mine, other, hive in ((before, after, replayed), (after, before, dirty)):
                for low in [x for x in mine if x not in other]:
                    key = _safe(lambda: hive.find_key(mine[low][0]))
                    if key is not None:
                        other[low] = _entry(key, mine[low][0])
        counts = {"keys_added": 0, "keys_deleted": 0, "keys_changed": 0,
                  "values_added": 0, "values_deleted": 0, "values_changed": 0}
        records: list[dict] = []

        def parent_written(path: str):
            parent = path.rpartition("\\")[0].lower()
            return after.get(parent, (None, None))[1]

        def rec(kind, path, ts, desc, d):
            records.append(dict(base, timestamp=_iso(ts), timestamp_desc=desc if ts else None, kind="event",
                                artifact_type=f"registry_replay:{kind}",
                                data={"hive": label, "key_path": path or None, **d}))

        for low in sorted(set(before) | set(after)):
            b, a = before.get(low), after.get(low)
            if b and a and b[1] == a[1] and b[2] == a[2]:
                continue
            path = (a or b)[0]
            change = "added" if b is None else "deleted" if a is None else "changed"
            counts[f"keys_{change}"] += 1
            if len(records) >= MAX_DELTA_RECORDS:
                continue
            tb, ta = b[1] if b else None, a[1] if a else None
            if change == "deleted":
                # the parent's last write after replay: the latest the key can have been deleted
                ts, desc = parent_written(path), "Parent Key Last Written (the logs deleted this key at or before)"
            else:
                ts, desc = ta, "Key Last Written (after the transaction logs were replayed)"
            vb = _values(b[3]) if b and (not a or b[2] != a[2]) else {}
            va = _values(a[3]) if a and (not b or b[2] != a[2]) else {}
            rec("key", path, ts, desc, {"change": change, "last_written_before": _iso(tb), "last_written_after": _iso(ta),
                                        "values_before": len(vb) if b and vb else None,
                                        "values_after": len(va) if a and va else None})
            for name in sorted(set(vb) | set(va)):
                x, y = vb.get(name), va.get(name)
                if x is not None and y is not None and _value_sig(x) == _value_sig(y):
                    continue
                vchange = "added" if x is None else "deleted" if y is None else "changed"
                counts[f"values_{vchange}"] += 1
                if len(records) >= MAX_DELTA_RECORDS:
                    continue
                d = {"change": vchange, "value_name": _safe((y or x).name, "") or "(Default)",
                     "last_written_before": _iso(tb), "last_written_after": _iso(ta)}
                if x is not None:
                    t = _value_text(x)
                    d.update(type_before=t["type"], data_before=t["data"], **{f"{k}_before": v for k, v in t.items()
                                                                            if k in ("encoding", "truncated")})
                if y is not None:
                    t = _value_text(y)
                    d.update(type_after=t["type"], data_after=t["data"], **{f"{k}_after": v for k, v in t.items()
                                                                          if k in ("encoding", "truncated")})
                rec("value", path, ts, desc, d)
        counts["records"] = len(records)
        counts["keys_compared"] = len(set(before) | set(after))
        counts["method"] = "every key" if nodes is None else "key nodes in changed pages"
        counts["truncated"] = len(records) >= MAX_DELTA_RECORDS
        return records, counts


def _report(result: dict, args) -> None:
    if args.compare_with and result.get("output_path"):
        result["comparison"] = _compare(result["output_path"], args.compare_with)
    if args.delta_out and result.get("recovered"):
        base = {"computer_name": args.comp_name, "user": args.user, "source_tool": DELTA_SOURCE_TOOL,
                "source_path": args.source_path or args.hive}
        try:
            records, counts = delta(args.hive, result["output_path"], base, args.label or Path(args.hive).name)
            if records:
                with open(args.delta_out, "a", encoding="utf-8") as fo:
                    for r in records:
                        fo.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
            result["delta"] = counts
        except Exception as exc:  # noqa: BLE001 -- the replayed hive is written; the delta is extra
            result["delta"] = {"error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(result))


def main() -> int:
    ap = argparse.ArgumentParser(description="Replay registry transaction logs into a base hive.")
    ap.add_argument("hive", help="Path to the base hive file")
    ap.add_argument("--log", default=None, help="Path to the .LOG file, if present")
    ap.add_argument("--log1", default=None, help="Path to the .LOG1 file, if present")
    ap.add_argument("--log2", default=None, help="Path to the .LOG2 file, if present")
    ap.add_argument("--output", required=True, help="Path to write the recovered hive to")
    ap.add_argument("--compare-with", default=None, help="Another replay of the same hive to compare the output with")
    ap.add_argument("--delta-out", default=None, help="Append the keys and values the replay changed to this JSONL "
                                                       "file (only when the logs held new data)")
    ap.add_argument("--comp-name", default=None, help="The computer name for the --delta-out records")
    ap.add_argument("--user", default=None, help="The profile a user hive belongs to, for the --delta-out records")
    ap.add_argument("--source-path", default=None, help="The hive's path in the image, for the records (default HIVE)")
    ap.add_argument("--label", default=None, help="The hive's name in the records (default the file's name)")
    args = ap.parse_args()

    try:
        from yarp import Registry
        from yarp.RegistryFile import HiveBinException
    except ImportError as exc:
        print(json.dumps({"recovered": False, "reason": f"yarp not importable: {exc}"}))
        return 1

    if args.log is None and args.log1 is None and args.log2 is None:
        print(json.dumps({"recovered": False, "reason": "no transaction log files provided"}))
        return 0

    try:
        with open(args.hive, "rb") as hive_fh:
            try:
                hive = Registry.RegistryHive(hive_fh)
            except HiveBinException as exc:
                print(json.dumps({"recovered": False, "reason": f"could not open base hive: {exc}"}))
                return 1

            log_fhs = [open(p, "rb") if p else None for p in (args.log, args.log1, args.log2)]
            try:
                result = hive.recover_auto(log_fhs[0], log_fhs[1], log_fhs[2])
            finally:
                for fh in log_fhs:
                    if fh:
                        fh.close()

            if result is None or result.is_new_log is None:
                # Nothing new in the logs -- the base hive was already
                # fully checkpointed. Not a failure; output == input.
                shutil.copy(args.hive, args.output)
                _report({"recovered": False, "reason": "no new data in transaction logs", "output_path": args.output}, args)
                return 0

            if result.recovered:
                hive.save_recovered_hive(args.output)
                _report({"recovered": True, "reason": "transaction log data applied", "output_path": args.output}, args)
                return 0

            print(json.dumps({"recovered": False, "reason": "log replay did not succeed"}))
            return 1
    except Exception as exc:  # noqa: BLE001 -- this process's whole job is to report success/failure
        # as JSON to its caller, never to crash silently with a bare traceback the
        # orchestrator would have to guess the meaning of.
        print(json.dumps({"recovered": False, "reason": f"{type(exc).__name__}: {exc}"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
