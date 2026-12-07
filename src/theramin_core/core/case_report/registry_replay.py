"""The Registry transaction logs page: what replaying each hive's .LOG1/.LOG2 changed (th_yarp_hive_flush.py
--delta-out), the registry's writes Windows had logged but not yet put into the hive file when the disk was acquired.

A key "added" or "changed" is timed by its last write after replay; a key "deleted" by its parent's (the latest the
deletion can have been). Value changes are shown on their key's row. Notable rows are matched by the Deleted registry
page's paths (registry_deleted.NOTABLE).
"""
from __future__ import annotations

from collections import Counter

from .registry_deleted import _hive, _short, notable

REG_REPLAY_LIMIT = 5000  # key rows per host (notable first, then newest first)
VALUES_SHOWN = 6         # value changes listed per key; the rest counted
HEX_CHARS = 48


def _data(d: dict, side: str) -> str:
    data = d.get(f"data_{side}")
    if d.get(f"encoding_{side}") == "hex" and isinstance(data, str):
        return "hex " + (data if len(data) <= HEX_CHARS else data[:HEX_CHARS] + "...")
    return _short(data)


def _value_change(d: dict) -> str:
    name = d.get("value_name") or "(Default)"
    if d.get("change") == "added":
        return f"+ {name} = {_data(d, 'after')}"
    if d.get("change") == "deleted":
        return f"- {name} (was {_data(d, 'before')})"
    return f"~ {name}: {_data(d, 'before')} -> {_data(d, 'after')}"


def registry_replay_section(recs: dict) -> dict:
    """{"rows": one per key the replay added, deleted or changed (notable first, then newest first), "summary"}."""
    values: dict = {}
    for r in recs.get("registry_replay:value", []):
        d = r["data"]
        values.setdefault((r.get("user"), d.get("hive"), (d.get("key_path") or "").lower()), []).append(d)
    rows, hives = [], {}
    for r in recs.get("registry_replay:key", []):
        d = r["data"]
        hive, path = _hive(d.get("hive")), d.get("key_path") or ""
        vals = values.get((r.get("user"), d.get("hive"), path.lower()), [])
        changes = [_value_change(v) for v in vals]
        rows.append({
            "user": r.get("user"), "hive": hive, "path": path or "(root)", "change": d.get("change"),
            "values": "; ".join(changes[:VALUES_SHOWN])
                      + (f"; +{len(changes) - VALUES_SHOWN} more" if len(changes) > VALUES_SHOWN else ""),
            "value_changes": len(changes), "time": r.get("timestamp"),
            "before": d.get("last_written_before"), "after": d.get("last_written_after"),
            "notable": notable(d.get("hive"), path)})
        h = hives.setdefault((hive, r.get("user")), {"hive": hive, "user": r.get("user"), "keys_added": 0,
                                                     "keys_deleted": 0, "keys_changed": 0, "values": 0})
        h[f"keys_{d.get('change')}"] = h.get(f"keys_{d.get('change')}", 0) + 1
        h["values"] += len(changes)
    rows.sort(key=lambda x: x["time"] or "", reverse=True)
    rows.sort(key=lambda x: x["notable"] is None)
    summary = {
        "keys": len(rows), "values": sum(len(v) for v in values.values()),
        "keys_added": sum(1 for x in rows if x["change"] == "added"),
        "keys_deleted": sum(1 for x in rows if x["change"] == "deleted"),
        "keys_changed": sum(1 for x in rows if x["change"] == "changed"),
        "newest": max((x["time"] for x in rows if x["time"]), default=None),
        "notable": sum(1 for x in rows if x["notable"]),
        "notable_kinds": sorted({x["notable"] for x in rows if x["notable"]}),
        # per kind, most first, and the services by name (a service key's leaf is its name)
        "notable_counts": [[k, n] for k, n in sorted(Counter(x["notable"] for x in rows if x["notable"]).items(),
                                                     key=lambda kn: (-kn[1], kn[0]))],
        "services": sorted({x["path"].rsplit("\\", 1)[-1] for x in rows if x["notable"] == "service"}),
        "hives": sorted(hives.values(), key=lambda h: (h["user"] or "", h["hive"])),
    }
    return {"rows": rows[:REG_REPLAY_LIMIT], "summary": summary, "truncated": len(rows) > REG_REPLAY_LIMIT}


__all__ = ["REG_REPLAY_LIMIT", "registry_replay_section"]
