#!/usr/bin/env python3
r"""
yarp_registry_deleted.py
==========================
Deleted registry keys and values recovered from a hive's free cells, the data
past its last hive bin and cell slack (yarp's RegistryRecover.Scanner), and
values deleted from a live key that its value list still points past
(RegistryKey.remnant_values), as JSONL records in theramin's envelope.

Installed as /opt/yarp_venv/bin/th_registry_deleted_parser.py.

GPL-3.0 ISOLATION, as yarp_hive_flush.py: yarp is GPL-3.0, so only this file
imports it, and it runs only as a subprocess in /opt/yarp_venv; nothing in
theramin_core imports it.

Each hive is scanned up to twice:
  - as on disk (the primary file): free cells there are what Windows had freed
    by the hive's last write to disk;
  - after replaying its transaction logs in memory (yarp's recover_auto, as
    yarp-print --recovery), when there are logs: this also finds keys and values
    deleted after that write, which the replayed hive the registry parsers read
    no longer has.
A record found in both is written once; `found_in` names the states it was in.
yarp builds the free map from a walk of every live key (free = allocated but
unreferenced, plus unallocated), so a state whose walk fails is not scanned that
way: skipping a damaged branch would make its live keys look deleted. When
neither state walks, only the unallocated cells are scanned (`hive_consistent`
false in the summary).

Each find is compared with the newest consistent live tree (replayed, else on
disk): a key with no live key at its path is "deleted"; one whose live key has
another last-write time is an older copy of a live key ("older copy"); one with
the same time is a stale duplicate and is not written; one whose parent chain no
longer resolves keeps the partial path yarp gives as partial_key_path, with no key_path
("partial path"). A recovered
key's last-write time is from before it was deleted; deleting a key or value
writes its parent key, so a live parent's last-write time is the latest the
deletion can have happened (`deleted_by`). Values that belong to a recovered
key are written with it; empty-named values with no data are only counted.

REFERENCES, checked on real hives: RegRipper's del.pl (Parse::Win32Registry, free cells) finds the
same keys and values in free cells on testdc01's user2-a NTUSER.DAT (2 keys,
6 values: the deleted Search\JumplistData RECmd also recovered) and Amcache.hve
(19 keys -- AmcacheParser's 13 deleted PnP devices and PermissionsCheckTestKey
-- and 908 values).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

SOURCE_TOOL = "yarp_registry_deleted.py"
MAX_DATA_BYTES = 4096   # binary data kept per value (hex)
MAX_STRING = 8192       # characters kept per string value
# 8-byte data read as a FILETIME when it falls between these (2000-01-01 and 2100-01-01): many deleted values are
# times (JumpListData, UserAssist-like counters, Search and Explorer state); labelled as a reading, not a fact
FILETIME_MIN, FILETIME_MAX = 125911584000000000, 157766976000000000
_USRCLASS_RELATIVE = ("AppData", "Local", "Microsoft", "Windows", "UsrClass.dat")


def _iso(dt) -> str | None:
    if dt is None:
        return None
    try:
        if dt.year < 1980 or dt.year > 2100:
            return None
        return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt.tzinfo is None else \
            dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (ValueError, OverflowError):
        return None


def _safe(fn, default=None):
    try:
        return fn()
    except Exception:  # noqa: BLE001 -- recovered structures are often damaged; a bad field is just missing
        return default


def _value(value) -> dict:
    """A recovered value: name, type, data (decoded where yarp can; binary as hex)."""
    from yarp import Registry

    out = {"name": _safe(value.name, ""), "type": _safe(value.type_str), "size": _safe(value.data_size)}
    try:
        data = value.data()
    except UnicodeDecodeError:
        data = _safe(value.data_raw)
    except Registry.RegistryException:
        data = None
        out["data_note"] = "data not recovered"
    if isinstance(data, str):
        data = data.rstrip("\x00")
        if len(data) > MAX_STRING:
            data, out["data_truncated"] = data[:MAX_STRING], True
    elif isinstance(data, list):
        data = [s.rstrip("\x00") if isinstance(s, str) else s for s in data]
    elif isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_DATA_BYTES:
            out["data_truncated"] = True
        data = bytes(data[:MAX_DATA_BYTES]).hex()
        out["data_encoding"] = "hex"
    out["data"] = data
    raw = _safe(value.data_raw)
    number = data if isinstance(data, int) and out["type"] in ("REG_QWORD", "REG_QWORD_LITTLE_ENDIAN") else \
        int.from_bytes(bytes(raw), "little") if isinstance(raw, (bytes, bytearray)) and len(raw) == 8 else None
    if number is not None and FILETIME_MIN <= number < FILETIME_MAX:
        out["data_as_filetime"] = _iso(datetime(1601, 1, 1) + timedelta(microseconds=number // 10))
    text = _utf16_text(raw) if out.get("data_encoding") == "hex" else None
    if text:
        out["data_as_text"] = text
    return out


def _utf16_text(raw) -> str | None:
    """Binary data (or a custom type, as device properties use) that is UTF-16LE text: the text, else None."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 8 or len(raw) % 2:
        return None
    try:
        text = bytes(raw[:MAX_DATA_BYTES]).decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    parts = [p for p in text.split("\x00") if p]   # REG_MULTI_SZ-like lists keep their parts
    if not parts or not all(c.isprintable() for p in parts for c in p) or sum(map(len, parts)) < 4:
        return None
    if sum(1 for c in "".join(parts) if c.isascii()) < len("".join(parts)) * 0.8:  # mostly ASCII, so not random bytes
        return None
    return "; ".join(parts)


def _value_signature(value) -> tuple:
    return (_safe(value.name, ""), _safe(value.type_raw), _safe(value.data_raw))


def _empty(value) -> bool:
    if _safe(value.name, "") != "":
        return False
    raw = _safe(value.data_raw, b"")
    return not raw or not bytes(raw).strip(b"\x00")


def _walk(hive, safe: bool = False):
    """(key, path) for every live key, in the order the walks always used (a stack: the last subkey first). Each
    path is its parent's plus the key's name -- what key.path() returns (checked on 1,012,701 keys of 28 real hive
    states, 2026-11-11), without climbing every key's parents again: that climb was most of a large hive's run
    (SOFTWARE, 266K keys: ~30 s of 93). safe: a key whose subkeys or name can't be read gives no subkeys / a None
    path (and its subkeys None paths), as _safe(key.path) did; otherwise the error is raised."""
    stack = [(hive.root_key(), "")]
    while stack:
        key, path = stack.pop()
        yield key, path
        subkeys = _safe(lambda: list(key.subkeys()), []) if safe else list(key.subkeys())
        for sub in subkeys:
            name = _safe(sub.name) if safe else sub.name()
            stack.append((sub, None if path is None or name is None else (f"{path}\\{name}" if path else name)))


def _live_tree(hive) -> dict:
    """{lower path: key} of the live keys."""
    return {path.lower(): key for key, path in _walk(hive)}


def _live_value_signature(live_keys: dict, path_lower: str, name_lower: str):
    """The signature of the live value with this (lower-case) name in the live key at this path, or None; the last
    one when names repeat. Looked up for the few value-list remnants only: a map of every live value's signature
    (2M values on a large SOFTWARE) took ~15 s of a hive's run."""
    key = live_keys.get(path_lower)
    found = None
    if key is not None:
        for v in key.values():
            if _safe(v.name, "").lower() == name_lower:
                found = _value_signature(v)
    return found


def _in_memory(path: str):
    """The file's bytes as an in-memory file: yarp reads a hive in tens of millions of small seek+read calls, which
    cost less on a BytesIO than on a buffered file (SOFTWARE's open + walk_everywhere: 15.4 -> 12.9 s)."""
    import io
    with open(path, "rb") as f:
        return io.BytesIO(f.read())


def _open_state(path: str, replay: bool):
    """(hive, file objects, problem) for one state; hive None when it can't be walked consistently."""
    from yarp import Registry, RegistryHelpers

    files = [_in_memory(path)]
    try:
        hive = Registry.RegistryHive(files[0])
    except Exception as exc:  # noqa: BLE001
        return None, files, f"not a readable primary file: {type(exc).__name__}: {exc}"
    if replay:
        logs = RegistryHelpers.DiscoverLogFiles(path)
        handles = []
        for p in (logs.log_path, logs.log1_path, logs.log2_path):
            handles.append(_in_memory(p) if p else None)
        files += [h for h in handles if h]
        if not any(handles):
            return None, files, "no transaction logs"
        try:
            result = hive.recover_auto(*handles)
        except Exception as exc:  # noqa: BLE001
            return None, files, f"logs not replayed: {type(exc).__name__}: {exc}"
        if not result.recovered:
            return None, files, "logs had nothing to replay"
    try:
        hive.walk_everywhere()
    except Exception as exc:  # noqa: BLE001
        return None, files, f"inconsistent: {type(exc).__name__}: {exc}"
    return hive, files, None


def _scan(hive, unallocated_only: bool = False):
    """(where, cell file offset or None, item) for every key and value yarp's scanner recovers."""
    from yarp import Registry, RegistryFile, RegistryRecover

    scanner = RegistryRecover.Scanner(hive, scan_remnant_data=not unallocated_only, scan_slack_space=not unallocated_only)
    cells = hive.registry_file.cell_map_unallocated if unallocated_only else hive.registry_file.cell_map_free
    for offset in sorted(cells):
        try:
            cell = hive.registry_file.get_cell_naive(offset - RegistryFile.BASE_BLOCK_LENGTH_PRIMARY)
        except Registry.RegistryException:
            continue
        for item in scanner.process_cell(cell):
            if not isinstance(item, bytes):
                yield "free cell", offset, item
    if unallocated_only:
        return
    remnant = scanner.virtual_cell()
    if remnant:
        for item in scanner.process_cell(remnant):
            if not isinstance(item, bytes):
                yield "past the last hive bin", None, item
    # sorted: effective_slack is a set of bytes, whose order changes with every process's hash seed, so the
    # records came out in another order on every run (same records)
    for slack in sorted(hive.effective_slack):
        for item in scanner.process_cell(slack[1:] if len(slack) % 2 else slack):
            if not isinstance(item, bytes):
                yield "cell slack", None, item


def _key_find(where, offset, item) -> tuple:
    """A recovered key as plain data (picklable: a state scanned in another process sends these back): everything
    the merge reads, its values deduplicated by signature in yarp's order, each (signature, empty, value record)."""
    full = _safe(item.path)
    vals, seen = [], []
    for v in _safe(lambda: list(item.values()), []) + _safe(lambda: list(item.remnant_values()), []):
        sig = _value_signature(v)
        if sig in seen:
            continue
        seen.append(sig)
        empty = _empty(v)
        vals.append((sig, empty, None if empty else _value(v)))
    return ("key", where, offset, {
        "full": full, "path_text": full if full is not None else _safe(item.path_partial, _safe(item.name, "")),
        "written": _safe(item.last_written_timestamp), "name": _safe(item.name), "class_name": _safe(item.classname),
        "subkey_count": _safe(item.subkeys_count), "value_count": _safe(item.values_count), "values": vals})


def _value_find(where, offset, item) -> tuple:
    empty = _empty(item)
    return ("value", where, offset, {"empty": empty, "sig": None if empty else _value_signature(item),
                                     "value": None if empty else _value(item)})


def _remnant_find(key, kpath) -> tuple | None:
    """The values a live key's value list still points past, as plain data: (path, [(empty, signature, lower-case
    name, value record)]), or None when it has none."""
    rems = _safe(lambda: list(key.remnant_values()), [])
    if not rems:
        return None
    out = []
    for v in rems:
        empty = _empty(v)
        out.append((empty, None if empty else _value_signature(v), None if empty else _safe(v.name, "").lower(),
                    None if empty else _value(v)))
    return kpath, out


def _state_finds(hive, unallocated_only: bool, remnants: bool = True) -> tuple[list, list]:
    """One state's finds, in the order the merge takes them: (free-cell/slack finds, remnant finds). remnants False:
    no walk for remnant finds (the newest state's come from the walk that builds its live tree)."""
    from yarp import Registry

    finds = []
    for where, offset, item in _scan(hive, unallocated_only):
        if isinstance(item, Registry.RegistryKey):
            finds.append(_key_find(where, offset, item))
        elif isinstance(item, Registry.RegistryValue):
            finds.append(_value_find(where, offset, item))
    rems = []
    if remnants and not unallocated_only:
        for key, kpath in _walk(hive, safe=True):
            r = _remnant_find(key, kpath)
            if r is not None:
                rems.append(r)
    return finds, rems


def _scan_on_disk(path: str, conn) -> None:
    """In a child process: the on-disk state opened and scanned while the parent replays the logs; sends
    (problem, finds, remnant finds) back over conn."""
    try:
        hive, files, problem = _open_state(path, False)
        result = (problem, *(_state_finds(hive, False) if hive is not None else ([], [])))
    except BaseException as exc:  # noqa: BLE001 -- the parent falls back to scanning it itself
        result = ("child failed", f"{type(exc).__name__}: {exc}", None)
    conn.send(result)
    conn.close()


# A hive this large with transaction logs has its on-disk state scanned in a child process while this one replays the
# logs and scans the result (SOFTWARE, 77 MB: the two states were most of the step's time, one after the other)
SPLIT_STATES_BYTES = 8 * 2**20


def _has_logs(path: str) -> bool:
    from yarp import RegistryHelpers
    logs = RegistryHelpers.DiscoverLogFiles(path)
    return any((logs.log_path, logs.log1_path, logs.log2_path))


def _start_on_disk_child(path: str):
    """(process, connection) scanning the on-disk state, or None when this hive is scanned in one process."""
    try:
        if os.path.getsize(path) < SPLIT_STATES_BYTES or not _has_logs(path):
            return None
        import multiprocessing as mp
        ctx = mp.get_context("fork")
        parent_conn, child_conn = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=_scan_on_disk, args=(path, child_conn), daemon=True)
        proc.start()
        child_conn.close()
        return proc, parent_conn
    except Exception:  # noqa: BLE001 -- no child: scanned here, as before
        return None


def _child_result(child):
    proc, conn = child
    try:
        result = conn.recv()
    except EOFError:
        result = ("child failed", "no result", None)
    proc.join()
    conn.close()
    return result


def scan_hive(path: str, label: str, computer_name=None, user=None, source_path=None) -> tuple[list[dict], dict]:
    """Never raises for a bad hive: ([], {"ok": False, ...})."""
    stats = {"hive": path, "ok": True, "states": {}, "keys": 0, "values": 0, "values_of_live_keys": 0,
             "stale_duplicates": 0, "empty_values": 0}
    child = _start_on_disk_child(path)
    # the log replay first (here), the on-disk state in the child meanwhile; without a child, both here
    replay_hive, replay_files, replay_problem = _open_state(path, True)
    disk_finds = None
    if child is not None:
        problem, finds, rems = _child_result(child)
        if problem == "child failed" or (replay_hive is None and problem is None):
            # the child broke, or the on-disk state is the newest consistent one (its live tree is needed here)
            disk_finds = None
        else:
            disk_finds = (problem, finds, rems)
    if disk_finds is not None:
        disk_hive, disk_files, disk_problem = None, [], disk_finds[0]
    else:
        disk_hive, disk_files, disk_problem = _open_state(path, False)
    stats["states"]["on disk"] = disk_problem or "scanned"
    stats["states"]["after log replay"] = replay_problem or "scanned"
    states = [("on disk", disk_hive, disk_files), ("after log replay", replay_hive, replay_files)]
    disk_ok = disk_hive is not None or (disk_finds is not None and disk_finds[0] is None)
    consistent = [n for n, ok in (("on disk", disk_ok), ("after log replay", replay_hive is not None)) if ok]
    stats["hive_consistent"] = bool(consistent)
    if not consistent:
        # neither state walks: only the cells nobody allocated are certain to be free
        from yarp import Registry as R
        try:
            fh = open(path, "rb")
            truncated = R.RegistryHiveTruncated(fh)
            list(truncated.scan())
            states.append(("unallocated", None, [fh]))
            per_state = [("on disk (unallocated cells only)", True, *_state_finds(truncated, True))]
        except Exception as exc:  # noqa: BLE001
            for _, _, files in states:
                for f in files:
                    f.close()
            stats.update(ok=False, problem=f"{type(exc).__name__}: {exc}")
            return [], stats
        live_keys = {}
    else:
        newest = replay_hive if replay_hive is not None else disk_hive
        # the newest consistent state's live tree and its remnant finds from one walk (they were two)
        live_keys, newest_rems = {}, []
        for key, kpath in _walk(newest):
            live_keys[kpath.lower()] = key
            r = _remnant_find(key, kpath)
            if r is not None:
                newest_rems.append(r)
        per_state = []
        if disk_ok:
            if disk_finds is not None:
                per_state.append(("on disk", False, disk_finds[1], disk_finds[2]))
            elif newest is disk_hive:
                per_state.append(("on disk", False, _state_finds(disk_hive, False, remnants=False)[0], newest_rems))
            else:
                per_state.append(("on disk", False, *_state_finds(disk_hive, False)))
        if replay_hive is not None:
            per_state.append(("after log replay", False, _state_finds(replay_hive, False, remnants=False)[0], newest_rems))
    return _merge(path, label, computer_name, user, source_path, stats, states, live_keys, per_state)


def _merge(path, label, computer_name, user, source_path, stats, states, live_keys, per_state):
    """The records from each state's finds, in the states' order (on disk, then after log replay), against the
    newest consistent live tree."""
    base = {"computer_name": computer_name, "user": user, "source_tool": SOURCE_TOOL,
            "source_path": source_path or path}
    keys: dict = {}     # signature -> record
    loose: dict = {}    # value signature -> record
    remnants: dict = {}
    key_value_sigs = set()

    for state, unallocated_only, finds, rems in per_state:
        for kind, where, offset, f in finds:
            if kind == "key":
                full, path_text, written = f["full"], f["path_text"], f["written"]
                live = live_keys.get(full.lower()) if full is not None else None
                if full is None:
                    status = "partial path"
                elif live is None:
                    status = "deleted"
                elif _safe(live.last_written_timestamp) == written:
                    stats["stale_duplicates"] += 1
                    continue
                else:
                    status = "older copy"
                values, sigs = [], []
                for sig, empty, value in f["values"]:
                    sigs.append(sig)
                    if empty:
                        stats["empty_values"] += 1
                        continue
                    values.append(value)
                key_value_sigs.update(sigs)
                sig = ((path_text or "").lower(), written, tuple(sorted(map(repr, sigs))))
                rec = keys.get(sig)
                if rec is None:
                    parent_path, _, _ = (full or "").rpartition("\\")
                    parent = live_keys.get(parent_path.lower()) if full is not None and status == "deleted" else None
                    deleted_by = _iso(_safe(parent.last_written_timestamp)) if parent is not None else None
                    timestamp = _iso(written)
                    rec = keys[sig] = dict(base, **{
                        "timestamp": timestamp,
                        "timestamp_desc": "Deleted Key Last Written (before deletion)" if timestamp else None,
                        "kind": "event", "artifact_type": "registry_deleted:key",
                        # a partial path (parent chain lost) is not written as key_path: readers would put it
                        # straight under the hive's root
                        "data": {"hive": label, "key_path": full,
                                 "partial_key_path": None if full is not None else path_text,
                                 "status": status, "key_name": f["name"],
                                 "class_name": f["class_name"],
                                 "deleted_by": deleted_by,
                                 "live_key_last_written": _iso(_safe(live.last_written_timestamp)) if live else None,
                                 "subkey_count": f["subkey_count"], "value_count": f["value_count"],
                                 "values": values, "found_in": [], "where": [], "cell_offsets": []}})
                d = rec["data"]
                if state not in d["found_in"]:
                    d["found_in"].append(state)
                if where not in d["where"]:
                    d["where"].append(where)
                if offset is not None and offset not in d["cell_offsets"]:
                    d["cell_offsets"].append(offset)
            else:
                if f["empty"]:
                    stats["empty_values"] += 1
                    continue
                sig = f["sig"]
                rec = loose.get(sig)
                if rec is None:
                    rec = loose[sig] = dict(base, **{
                        "timestamp": None, "timestamp_desc": None, "kind": "event",
                        "artifact_type": "registry_deleted:value",
                        "data": {"hive": label, "key_path": None, "status": "deleted", **f["value"],
                                 "found_in": [], "where": [], "cell_offsets": []}})
                d = rec["data"]
                if state not in d["found_in"]:
                    d["found_in"].append(state)
                if where not in d["where"]:
                    d["where"].append(where)
                if offset is not None and offset not in d["cell_offsets"]:
                    d["cell_offsets"].append(offset)

        # values a live key's value list still points past: deleted from that key (or moved out of the list)
        for kpath, vals in rems:
            for empty, vsig, vname, value in vals:
                if empty:
                    stats["empty_values"] += 1
                    continue
                sig = (kpath.lower() if kpath else None, vsig)
                live_sig = _live_value_signature(live_keys, (kpath or "").lower(), vname)
                if live_sig == sig[1]:
                    stats["stale_duplicates"] += 1
                    continue
                rec = remnants.get(sig)
                if rec is None:
                    live = live_keys.get((kpath or "").lower())
                    written = _iso(_safe(live.last_written_timestamp)) if live is not None else None
                    rec = remnants[sig] = dict(base, **{
                        "timestamp": written,
                        "timestamp_desc": "Key Last Written (the value was deleted at or before this)" if written else None,
                        "kind": "event", "artifact_type": "registry_deleted:value",
                        "data": {"hive": label, "key_path": kpath,
                                 "status": "other data (a live value has this name)" if live_sig else "deleted",
                                 **value, "deleted_by": written, "found_in": [],
                                 "where": ["the key's value list"], "cell_offsets": []}})
                if state not in rec["data"]["found_in"]:
                    rec["data"]["found_in"].append(state)

    for _, _, files in states:
        for f in files:
            f.close()
    loose_out = [r for s, r in loose.items() if s not in key_value_sigs]
    records = list(keys.values()) + loose_out + list(remnants.values())
    stats.update(keys=len(keys), values=len(loose_out), values_of_live_keys=len(remnants))
    return records, stats


WORKER_MEMORY = 1536 * 2**20


def _find_case_insensitive(base: str, parts) -> str | None:
    current = base
    for part in parts:
        try:
            current = os.path.join(current, next(n for n in os.listdir(current) if n.lower() == part.lower()))
        except (StopIteration, OSError):
            return None
    return current if os.path.isfile(current) else None


def _default_workers(n_hives: int) -> int:
    """The CPUs (at most 4), no more than MemAvailable / WORKER_MEMORY: a large SOFTWARE hive's two walks peaked at
    ~1 GB in one process (testpc01, 77 MB hive)."""
    workers = min(4, os.cpu_count() or 1, n_hives)
    try:
        with open("/proc/meminfo") as f:
            avail = next(int(line.split()[1]) * 1024 for line in f if line.startswith("MemAvailable:"))
        workers = min(workers, max(1, avail // WORKER_MEMORY))
    except (OSError, StopIteration, ValueError):
        pass
    return max(1, workers)


def _scan_all(hives, comp_name, workers=None):
    """scan_hive for each (path, label, user), the results in the hives' order. Several at once in processes (each
    hive is its own work: two full walks in yarp, CPU-bound), the largest first, so the biggest (SOFTWARE) isn't
    left until last; one worker: in this process."""
    workers = max(1, workers) if workers else _default_workers(len(hives))
    if workers == 1 or len(hives) < 2:
        return [scan_hive(h, label, comp_name, user) for h, label, user in hives]
    from concurrent.futures import ProcessPoolExecutor

    def size(h):
        try:
            return os.path.getsize(h)
        except OSError:
            return 0
    order = sorted(range(len(hives)), key=lambda i: -size(hives[i][0]))
    with ProcessPoolExecutor(max_workers=min(workers, len(hives))) as pool:
        futures = {i: pool.submit(scan_hive, hives[i][0], hives[i][1], comp_name, hives[i][2]) for i in order}
        return [futures[i].result() for i in range(len(hives))]


def main() -> None:
    parser = argparse.ArgumentParser(description="Deleted registry keys and values (yarp's recovery), as JSONL.")
    parser.add_argument("hives", nargs="*", help="Hive files (SYSTEM, SOFTWARE, SAM, SECURITY, Amcache.hve, ...); "
                                                 "their .LOG1/.LOG2 beside them are replayed in memory")
    parser.add_argument("--users-dir", default=None, help="Users folder: adds every profile's NTUSER.DAT and UsrClass.dat")
    parser.add_argument("-o", "--output", default=None)
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("--workers", type=int, default=None,
                        help="Hives scanned at once (default: the CPUs, at most 4, and no more than free memory allows)")
    args = parser.parse_args()
    if not args.hives and args.users_dir is None:
        parser.error("give hive files and/or --users-dir")

    hives = [(h, os.path.basename(h), None) for h in args.hives]
    if args.users_dir:
        for profile in sorted(os.listdir(args.users_dir)):
            pdir = os.path.join(args.users_dir, profile)
            if not os.path.isdir(pdir) or os.path.islink(pdir):
                continue
            for parts, label in ((("NTUSER.DAT",), "NTUSER.DAT"), (_USRCLASS_RELATIVE, "UsrClass.dat")):
                hive = _find_case_insensitive(pdir, parts)
                if hive is not None:
                    hives.append((hive, label, profile))

    records, problems, summary = [], [], []
    for recs, stats in _scan_all(hives, args.comp_name, args.workers):
        records.extend(recs)
        summary.append(stats)
        if not stats["ok"]:
            problems.append(f"{stats['hive']}: could not be read ({stats.get('problem')})")
        elif not stats["hive_consistent"]:
            problems.append(f"{stats['hive']}: neither the file nor its log replay walks; unallocated cells only")
    records.sort(key=lambda r: (r["timestamp"] is None, r["timestamp"] or ""))

    out = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec, default=str) + "\n")
    finally:
        if args.output:
            out.close()
    for problem in problems:
        print(f"WARNING: {problem}", file=sys.stderr)
    for s in summary:
        print(f"  {s['hive']}: {s['keys']} keys, {s['values']} values, {s['values_of_live_keys']} values of live keys "
              f"({', '.join(f'{k}: {v}' for k, v in s['states'].items())})", file=sys.stderr)
    name = os.path.basename(sys.argv[0])
    where = args.output or "stdout"
    print(f"{name}: {len(records)} records -> {where}" if records else f"{name}: nothing found -> {where}", file=sys.stderr)
    if hives and all(not s["ok"] for s in summary):
        sys.exit(1)


if __name__ == "__main__":
    main()
