"""The Deleted registry entries page: keys and values th_registry_deleted_parser.py (yarp) recovered from free cells,
cell slack and live keys' value lists, in the image's own hives as on disk and after their logs were replayed.

A recovered key's time is its last write before it was deleted; deleted_by (its live parent's last write) is the
latest the deletion can have been. "partial path": its parent chain is gone, so the path starts part way down.
"older copy": a live key with the same path has another last-write time. Notable rows are matched by path below.
"""
from __future__ import annotations

import re

REG_DELETED_LIMIT = 5000  # rows per host (keys first, then values, newest first)
VALUES_SHOWN = 6          # values listed per key; the rest counted
DATA_CHARS = 160

# (pattern on "<hive>\<path>", lower case; why a deleted entry there matters)
NOTABLE = [
    (r"\\currentversion\\(run|runonce|runonceex|runservices|runservicesonce)(\\|$)", "autostart (Run key)"),
    (r"\\currentversion\\explorer\\startupapproved\\", "autostart (StartupApproved)"),
    (r"\\currentversion\\winlogon(\\|$)", "Winlogon (logon programs, auto-logon)"),
    (r"\\image file execution options\\", "Image File Execution Options (debugger hijack)"),
    (r"\\silentprocessexit\\", "SilentProcessExit (monitor process hijack)"),
    (r"^system\\controlset\d+\\services\\[^\\]+$", "service"),
    (r"^system\\controlset\d+\\services\\[^\\]+\\parameters(\\|$)", "service parameters (ServiceDll)"),
    (r"^security\\policy\\secrets\\", "LSA secret"),
    (r"^security\\policy\\accounts\\", "LSA account rights"),
    (r"^sam\\sam\\domains\\account\\users\\", "SAM account"),
    (r"^sam\\sam\\domains\\(account|builtin)\\aliases\\", "SAM group"),
    (r"\\schedule\\taskcache\\(tasks|tree|boot|logon|plain)\\", "scheduled task"),
    (r"\\windows defender\\exclusions\\", "Defender exclusion"),
    (r"\\policies\\microsoft\\windows defender\\", "Defender policy"),
    (r"\\enum\\usbstor\\|\\enum\\usb\\|\\windows portable devices\\devices\\", "USB / storage device"),
    (r"\\mounteddevices(\\|$)|\\mountpoints2\\", "mounted volume / drive"),
    (r"\\terminal server client\\(servers|default)(\\|$)", "RDP client history"),
    # the printer or device key itself, not each of its subkeys
    (r"\\print\\printers\\[^\\]*\(redirected[^\\]*$|\\enum\\swd\\printenum\\[^\\]+$", "RDP-redirected printer (a remote session)"),
    (r"\\explorer\\(recentdocs|runmru|typedpaths|wordwheelquery|comdlg32|userassist)(\\|$)", "user activity history (cleared?)"),
    (r"\\search\\jumplistdata(\\|$)", "JumpListData (program use times)"),
    (r"\\internet explorer\\typedurls(\\|$)", "typed URLs"),
    (r"\\sysinternals\\", "Sysinternals tool used (EULA accepted)"),
    (r"\\appcompatflags\\(layers|compatibility assistant)\\", "compatibility flags / PCA"),
    (r"^amcache.hve\\root\\inventoryapplicationfile\\", "Amcache file entry"),
    (r"^amcache.hve\\root\\inventoryapplication\\", "Amcache program"),
    (r"\\bam\\state\\usersettings\\", "BAM entry"),
]
_NOTABLE = [(re.compile(p), why) for p, why in NOTABLE]
# Deleted as part of normal operation: listed, not flagged. Per-user service instances (<service>_<LUID hex>) are
# removed at logoff (RECmd's 22 "extra" services on TESTPC03); Amcache's own write test creates and deletes
# PermissionsCheckTestKey (four copies on testdc01's Amcache.hve).
ROUTINE = [
    r"^system\\controlset\d+\\services\\[^\\]+_[0-9a-f]{4,6}(\\|$)",
    r"\\permissionschecktestkey(\\|$)",
]
_ROUTINE = [re.compile(p) for p in ROUTINE]
HEX_CHARS = 48  # hex shown per value on the page (the JSONL keeps up to 4 KB)

_HIVE_ROOT = {"system": "SYSTEM", "software": "SOFTWARE", "sam": "SAM", "security": "SECURITY",
              "amcache.hve": "Amcache.hve", "ntuser.dat": "NTUSER.DAT", "usrclass.dat": "UsrClass.dat"}


def _hive(label) -> str:
    return _HIVE_ROOT.get((label or "").lower(), label or "")


def _short(v) -> str:
    if v is None:
        return ""
    s = ", ".join(map(str, v)) if isinstance(v, list) else str(v)
    return s if len(s) <= DATA_CHARS else s[:DATA_CHARS] + "..."


def _value_text(v: dict) -> str:
    data = v.get("data_as_filetime") and f"{v['data_as_filetime']} (as a FILETIME)" or \
        v.get("data_as_text") and _short(v["data_as_text"]) or _short(v.get("data"))
    if v.get("data_encoding") == "hex" and not v.get("data_as_filetime") and not v.get("data_as_text"):
        raw = v.get("data") or ""
        data = "hex " + (raw if len(raw) <= HEX_CHARS else raw[:HEX_CHARS] + "...")
    name = v.get("name") or "(Default)"
    return f"{name} = {data}" if data else name


def notable(hive: str, path: str | None) -> str | None:
    full = f"{_hive(hive)}\\{path or ''}".lower()
    if any(rx.search(full) for rx in _ROUTINE):
        return None
    for rx, why in _NOTABLE:
        if rx.search(full):
            return why
    return None


def registry_deleted_section(recs: dict) -> dict:
    """{"rows": one per recovered key or value (notable first, then newest first), "summary": counts}."""
    keys, values = [], []
    for r in recs.get("registry_deleted:key", []):
        d = r["data"]
        path = d.get("key_path") or d.get("partial_key_path")
        vals = d.get("values") or []
        keys.append({
            "kind": "key", "user": r.get("user"), "hive": _hive(d.get("hive")), "path": path,
            "path_complete": d.get("key_path") is not None, "status": d.get("status"),
            "name": None, "data": "; ".join(_value_text(v) for v in vals[:VALUES_SHOWN])
                                  + (f"; +{len(vals) - VALUES_SHOWN} more" if len(vals) > VALUES_SHOWN else ""),
            "value_count": len(vals), "time": r.get("timestamp"), "deleted_by": d.get("deleted_by"),
            "live_key_time": d.get("live_key_last_written"),
            "log_only": d.get("found_in") == ["after log replay"],
            "notable": notable(d.get("hive"), path) if d.get("status") != "older copy" else None})
    for r in recs.get("registry_deleted:value", []):
        d = r["data"]
        values.append({
            "kind": "value", "user": r.get("user"), "hive": _hive(d.get("hive")), "path": d.get("key_path"),
            "path_complete": d.get("key_path") is not None, "status": d.get("status"),
            "name": d.get("name") or "(Default)", "data": _value_text(dict(d, name="x")).partition(" = ")[2],
            "value_count": None, "time": r.get("timestamp"), "deleted_by": d.get("deleted_by"), "live_key_time": None,
            "log_only": d.get("found_in") == ["after log replay"],
            "notable": notable(d.get("hive"), d.get("key_path")) if d.get("key_path") else None})
    rows = keys + values
    # newest first inside each group: notable, then keys (deleted, older copies, partial paths), then values
    rows.sort(key=lambda x: x["time"] or "", reverse=True)
    rank = {"deleted": 0, "older copy": 1, "partial path": 2}
    rows.sort(key=lambda x: (x["notable"] is None, x["kind"] != "key", rank.get(x["status"], 3)))
    summary = {
        "keys": len(keys), "values": len(values),
        "deleted_keys": sum(1 for k in keys if k["status"] == "deleted"),
        "partial_path_keys": sum(1 for k in keys if k["status"] == "partial path"),
        "older_copies": sum(1 for k in keys if k["status"] == "older copy"),
        "values_of_live_keys": sum(1 for v in values if v["path"]),
        "log_only": sum(1 for x in rows if x["log_only"]),
        "notable": sum(1 for x in rows if x["notable"]),
        "notable_kinds": sorted({x["notable"] for x in rows if x["notable"]}),
        "hives": sorted({x["hive"] for x in rows}),
    }
    return {"rows": rows[:REG_DELETED_LIMIT], "summary": summary, "truncated": len(rows) > REG_DELETED_LIMIT}


__all__ = ["NOTABLE", "REG_DELETED_LIMIT", "ROUTINE", "notable", "registry_deleted_section"]
