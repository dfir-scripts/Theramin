"""Volume shadow copies: the copies a volume holds or held, how they were made and removed, and the settings that
govern them (the Volume shadow copies page, under Files & user activity)."""
from __future__ import annotations

import re
import struct
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from zoneinfo import ZoneInfo
try:
    from theramin_core.core.normalize import _load_zone_table, convert_local
except ImportError:  # installed in /opt/venv/bin beside the other th_ copies
    try:
        from th_normalize import _load_zone_table, convert_local
    except ImportError:  # CommitTime then stays local only
        _load_zone_table = convert_local = None

from ._common import rec, _int


CATALOG = "{3808876b-c176-4e48-b7ae-04046e6cc752}"
_GUID = re.compile(r"\{?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\}?", re.I)
_SHADOW_DEVICE = re.compile(r"HarddiskVolumeShadowCopy(\d+)", re.I)

# (provider, event ID): (what it says, category). Categories: deleted, created, listed, error, service, routine.
# VSS, Volsnap, Security and Backup labels follow the events' own messages; System-Restore 8300-8303 and
# VolumeSnapshot-Driver are named after their fields (no message text here), see the page's note.
SHADOW_EVENTS = {
    ("Volsnap", 25): ("Shadow copies deleted: the shadow copy storage could not grow in time", "deleted"),
    ("Volsnap", 33): ("Oldest shadow copy deleted to keep the shadow copy storage below its limit", "deleted"),
    ("Volsnap", 35): ("Shadow copies aborted: the shadow copy storage failed to grow", "deleted"),
    ("Volsnap", 36): ("Shadow copies aborted: the shadow copy storage could not grow (user-imposed limit)", "deleted"),
    ("Microsoft-Windows-Backup", 524): ("Backup catalog deleted", "deleted"),
    ("VSS", 8224): ("VSS service stopped after its idle timeout (it had been running)", "service"),
    ("VSS", 8225): ("VSS service stopped by the Service Control Manager (shutdown)", "service"),
    ("VSS", 8193): ("VSS error: unexpected error calling a routine", "error"),
    ("VSS", 8194): ("VSS error: unexpected error querying for the IVssWriterCallback interface", "error"),
    ("VSS", 12289): ("VSS error: unexpected error", "error"),
    ("VSS", 13): ("VSS: a COM server could not be started", "error"),
    ("Microsoft-Windows-Security-Auditing", 4904): ("VSSAudit registered as a security event source (VSS making a shadow copy)", "created"),
    ("Microsoft-Windows-Security-Auditing", 4905): ("VSSAudit unregistered as a security event source", "created"),
    ("Microsoft-Windows-Security-Auditing", 8222): ("Shadow copy created", "created"),
    ("VSSAudit", 8222): ("Shadow copy created", "created"),
    ("Microsoft-Windows-System-Restore", 8300): ("System Restore: shadow copy (SnapshotPath)", "created"),
    ("Microsoft-Windows-System-Restore", 8301): ("System Restore: shadow copy scanned (file counts, ErrorCode)", "created"),
    ("Microsoft-Windows-System-Restore", 8302): ("System Restore: shadow copy scanned (file counts, ErrorCode)", "created"),
    ("Microsoft-Windows-System-Restore", 8303): ("System Restore: shadow copy scanned (file counts, ErrorCode)", "created"),
    ("Microsoft-Windows-VolumeSnapshot-Driver", 104): ("Shadow copies counted on a volume (SnapshotCount)", "listed"),
    ("Microsoft-Windows-VolumeSnapshot-Driver", 106): ("Shadow copy listed (SnapshotGuid, CommitTime)", "listed"),
}
DRIVER = "Microsoft-Windows-VolumeSnapshot-Driver"
SERVICES = {"vss": "Volume Shadow Copy", "swprv": "Microsoft Software Shadow Copy Provider",
            "sdrsvc": "Windows Backup (System Restore's scheduled restore points)", "wbengine": "Block Level Backup Engine (Windows Server Backup)"}
# Programs whose runs (Prefetch) matter here.
TOOLS = {
    "VSSADMIN.EXE": "lists, creates, resizes and deletes shadow copies",
    "DISKSHADOW.EXE": "creates and exposes shadow copies (scripted)",
    "WBADMIN.EXE": "Windows Server Backup command line (backups, catalog deletion)",
    "VSSVC.EXE": "the VSS service: runs while a shadow copy is made",
    "NTDSUTIL.EXE": "IFM copies ntds.dit and the hives through a shadow copy",
    "ESENTUTL.EXE": "/vss copies a locked file through a shadow copy",
}
# Commands (event logs, PowerShell history), most telling first.
COMMAND_KINDS = (
    ("deletes shadow copies or backups", "bad", re.compile(
        r"delete\s+shadows|shadowcopy\s+delete|resize\s+shadowstorage|win32_shadowcopy.{0,200}(delete|remove-ciminstance|remove-wmiobject)|"
        r"(get-wmiobject|get-ciminstance|gwmi|gcim).{0,40}win32_shadowcopy.{0,200}(delete|remove)|wbadmin(\.exe)?\s+delete|"
        r"delete\s+catalog|vssadmin(\.exe)?\s+delete", re.I | re.S)),
    ("creates, exposes or reads a shadow copy", "warn", re.compile(
        r"create\s+shadow|shadowcopy\s+call\s+create|win32_shadowcopy.{0,200}create|diskshadow|expose\s|ntdsutil.{0,200}ifm|"
        r"esentutl.{0,200}/vss|harddiskvolumeshadowcopy|\\\\\?\\globalroot|vssown", re.I | re.S)),
    ("lists shadow copies", "none", re.compile(r"list\s+shadows|shadowcopy|vssadmin|win32_shadowcopy|wbadmin", re.I)),
)
COMMAND_FIELDS = ("CommandLine", "ScriptBlockText", "Payload", "HostApplication", "ParentCommandLine", "ContextInfo")
EVENT_LIMIT = 3000   # the newest per host on the page (copies and counts come from all of them)
COMMAND_LIMIT = 2000


def _filetime(raw: Optional[str], offset: int = 8) -> Optional[str]:
    try:
        b = bytes.fromhex(raw or "")
        v = struct.unpack_from("<Q", b, offset)[0]
    except (ValueError, struct.error):
        return None
    if not v:
        return None
    return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=v // 10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _local_to_utc(value: Optional[str], zone_name: Optional[str]) -> Optional[str]:
    """CommitTime (VolumeSnapshot-Driver 106) is local wall-clock time, though written with a Z."""
    if not value or not zone_name or _load_zone_table is None:
        return None
    try:
        zone = ZoneInfo(_load_zone_table().get(zone_name) or zone_name)
        naive = datetime.fromisoformat(value.rstrip("Z")[:26])
    except (ValueError, KeyError, OSError, TypeError):
        return None
    utc, _method, _flags = convert_local(naive, zone)
    return utc


def _volume_letters(recs: dict) -> dict[str, str]:
    """{volume GUID (lower): drive letter} from SPP\\Clients (System Protection) and MountedDevices."""
    out: dict[str, str] = {}
    for r in recs.get("thirdparty:spp_licensing_clients", []):
        for v in r["data"].get("values") or []:
            for s in (v.get("value") if isinstance(v.get("value"), list) else [v.get("value")]):
                m = re.search(r"Volume\{([0-9a-f-]{36})\}\\:\(([A-Z])%3A\)", s or "", re.I)
                if m:
                    out[m.group(1).lower()] = m.group(2).upper() + ":"
    by_raw: dict[str, str] = {}
    vols: list[tuple[str, str]] = []
    for r in recs.get("usb:mounted_device", []):
        d = r["data"]
        name, raw = d.get("mount_name") or "", (d.get("raw_hex") or "").lower()
        m = re.match(r"\\DosDevices\\([A-Z]):$", name, re.I)
        if m:
            by_raw[raw] = m.group(1).upper() + ":"
            if raw.startswith("444d494f3a49443a") and len(raw) >= 48:  # "DMIO:ID:" + the GPT partition GUID
                try:
                    out.setdefault(str(uuid.UUID(bytes_le=bytes.fromhex(raw[16:48]))), m.group(1).upper() + ":")
                except ValueError:
                    pass
        g = _GUID.search(name)
        if g and name.lower().startswith("\\??\\volume{"):
            vols.append((g.group(1).lower(), raw))
    for g, raw in vols:
        if raw in by_raw:
            out.setdefault(g, by_raw[raw])
    return out


def _event_text(data: dict) -> str:
    parts = [str(data[k]) for k in COMMAND_FIELDS if data.get(k)]
    if not parts:
        inner = data.get("Data")
        if isinstance(inner, dict):
            inner = inner.get("#text")
        if isinstance(inner, list):
            parts = [str(x) for x in inner if x]
        elif inner:
            parts = [str(inner)]
    return " ".join(parts)


def _command_kind(text: str) -> Optional[tuple[str, str]]:
    for label, level, rx in COMMAND_KINDS:
        if rx.search(text or ""):
            return label, level
    return None


def _detail(e: dict) -> str:
    """The fields that matter, in one line (SourceFile/Line/Tag and Binary left out)."""
    d = e["data"]
    skip = {"SourceFile", "SourceLine", "SourceTag", "SourceFileID", "Binary", "NTSTATUS", "VolumeIdLength", "VolumeLabelLength",
            "DeviceNameLength", "VendorIdLength", "ProductIdLength", "ProductRevisionLength", "DeviceSerialNumberLength",
            "AdapterSerialNumberLength", "DeviceGuid", "VendorId", "ProductId", "ProductRevision", "DeviceSerialNumber",
            "BusType", "AdapterSerialNumber", "VolumeId", "VolumeLabel"}
    if e["provider"] in ("VSS",) or set(d) <= {"Data", "Binary"}:
        return _event_text(d)[:600]
    return " · ".join(f"{k}: {v}" for k, v in d.items() if k not in skip and v not in (None, "", []))[:600]


def shadow_copies_section(recs: dict) -> dict:
    zone = (recs.get("system_config:timezone") or [{"data": {}}])[0]["data"].get("TimeZoneKeyName")
    letters = _volume_letters(recs)
    sh = recs.get("_shadow") or {"stores": [], "events": []}

    # Store files in System Volume Information ($MFT): {GUID}{3808876b-...} per shadow copy, {3808876b-...} the catalog.
    stores, by_guid = [], {}
    for s in sh["stores"]:
        name = re.split(r"[/\\]", s["path"])[-1]
        low = name.lower()
        g = _GUID.match(name)
        guid = g.group(1).lower() if g and low.endswith(CATALOG) and low != CATALOG else None
        kind = ("shadow copy" if guid else "catalog" if low == CATALOG else "System Restore snapshot properties")
        row = {**s, "name": name, "guid": guid, "kind": kind}
        stores.append(row)
        if guid:  # the live entry wins over a deleted one of the same name
            if guid not in by_guid or (by_guid[guid]["deleted"] and not row["deleted"]):
                by_guid[guid] = row
    mft_parsed = bool(recs.get("_mft_entries")) or bool(stores)

    # Each copy as VolumeSnapshot-Driver 106 lists it at every volume arrival (boot), with its CommitTime.
    copies: dict[str, dict] = {}
    last_count: dict[str, dict] = {}
    counts: dict[str, list] = defaultdict(list)  # each volume's 104 times, oldest first
    for e in sh["events"]:
        d = e["data"]
        if e["provider"] == DRIVER and e["event_id"] == 106 and d.get("SnapshotGuid"):
            g = _GUID.search(str(d["SnapshotGuid"]))
            if not g:
                continue
            c = copies.setdefault(g.group(1).lower(), {"listed": 0, "first_listed": e["time"], "volume_guid": None,
                                                       "commit_local": None, "doc_id": e["doc_id"]})
            c["listed"] += 1
            c["last_listed"] = e["time"]
            c["last_deleted_flag"] = d.get("Deleted")
            c["visible"] = d.get("Visible")
            v = _GUID.search(str(d.get("TargetVolumeGuid") or ""))
            c["volume_guid"] = v.group(1).lower() if v else c["volume_guid"]
            c["commit_local"] = d.get("CommitTime") or c["commit_local"]
        if e["provider"] == DRIVER and e["event_id"] == 104:
            v = _GUID.search(str(d.get("TargetVolumeGuid") or ""))
            if v:
                last_count[v.group(1).lower()] = {"time": e["time"], "count": _int(d.get("SnapshotCount")),
                                                  "deleted": _int(d.get("CountDeleted"))}
                counts[v.group(1).lower()].append(e["time"])
    # Which copy a device name (HarddiskVolumeShadowCopyN, numbered afresh at each boot) is: the Ntfs events of a copy's
    # arrival name both it and its ID (VolumeCorrelationId), in the same boot. A Volsnap deletion names only the device.
    device_copy: dict[str, str] = {}
    event_copy: dict[str, str] = {}
    removed: dict[str, dict] = {}
    for e in sh["events"]:
        d = e["data"]
        if e["provider"] == DRIVER and e["event_id"] == 103:  # a volume's copies listed afresh (boot): numbering starts over
            device_copy.clear()
        dev = _SHADOW_DEVICE.search(str(d.get("DeviceName") or ""))
        if not dev:
            continue
        name = dev.group(0).lower()
        corr = _GUID.search(str(d.get("VolumeCorrelationId") or ""))
        if corr and corr.group(1).lower() in (set(copies) | set(by_guid)):
            device_copy[name] = corr.group(1).lower()
        guid = device_copy.get(name)
        if guid:
            event_copy[e["doc_id"]] = guid
            label, cat = SHADOW_EVENTS.get((e["provider"], e["event_id"]), (None, None))
            if cat == "deleted":
                removed.setdefault(guid, {"time": e["time"], "event": f"{e['provider']} {e['event_id']}", "doc_id": e["doc_id"]})
    rows = []
    for guid in sorted(set(copies) | set(by_guid)):
        c, s = copies.get(guid, {}), by_guid.get(guid)
        vg = c.get("volume_guid")
        last_enum = last_count.get(vg) if vg else None
        listed_last = bool(last_enum and c.get("last_listed") and c["last_listed"] >= last_enum["time"])
        # The first listing of its volume after its last one that left it out: it was gone by then.
        gone_by = next((x for x in counts.get(vg, []) if c.get("last_listed") and x > c["last_listed"]), None) if vg else None
        if s and not s["deleted"]:
            state, level = "on the volume", "ok"
        elif s:
            state, level = "store file deleted", "bad"
        elif mft_parsed and c:
            state, level = "no store file in $MFT", "warn"
        else:
            state, level = "not known (no $MFT)", "none"
        rows.append({
            "guid": guid, "volume_guid": vg, "volume": letters.get(vg) if vg else (s and (s.get("volume") or "Windows volume")),
            "created": _local_to_utc(c.get("commit_local"), zone) if c.get("commit_local") else None,
            "created_local": (c.get("commit_local") or "").rstrip("Z") or None,
            "store_created": s and s.get("created"), "store_modified": s and s.get("modified"), "size": s and s.get("size"),
            "store_path": s and s.get("path"), "store_deleted": s and s["deleted"], "listed": c.get("listed", 0),
            "first_listed": c.get("first_listed"), "last_listed": c.get("last_listed"), "listed_at_last_boot": listed_last, "gone_by": gone_by,
            "deleted_flag": c.get("last_deleted_flag"), "state": state, "level": level, "doc_id": c.get("doc_id"),
            "removed": removed.get(guid),
        })
    rows.sort(key=lambda r: r["created"] or r["store_created"] or r["first_listed"] or "", reverse=True)

    # Events, commands.
    events, commands = [], []
    for e in sh["events"]:
        d, key = e["data"], (e["provider"], e["event_id"])
        text = _event_text(d)
        kind = _command_kind(text) if any(d.get(k) for k in COMMAND_FIELDS) else None
        if kind:
            commands.append({**rec(e), "time": e["time"], "source": f"{e['channel']} {e['event_id']}", "command": text[:4000],
                             "kind": kind[0], "level": kind[1], "user": d.get("SubjectUserName") or d.get("User"), "doc_id": e["doc_id"]})
        label, cat = SHADOW_EVENTS.get(key, (None, None))
        if key in (("Microsoft-Windows-Security-Auditing", 4904), ("Microsoft-Windows-Security-Auditing", 4905)) and d.get("AuditSourceName") != "VSSAudit":
            continue
        if label is None:
            if kind:
                label, cat = f"Command: {kind[0]}", "command"
            elif e["provider"] == "Service Control Manager":
                label, cat = f"{d.get('param1')} service: {d.get('param2')}", "service"
            elif e["provider"] in (DRIVER, "Microsoft-Windows-Ntfs"):  # each shadow copy's arrival as a volume
                label, cat = f"{e['provider'].replace('Microsoft-Windows-', '')} {e['event_id']}", "routine"
            elif e["provider"] == "Microsoft-Windows-Kernel-General" and e["event_id"] == 11:
                # A hive inside a snapshot opened read-only (its log can't be written): on TESTPC01 and DESKTOP-TEST001, with nothing else
                # pointing to a tool, so listed but not raised.
                label = ("Registry hive in a shadow copy opened read-only (STATUS_MEDIA_WRITE_PROTECTED)"
                         if str(d.get("Status") or "").lower() == "0xc00000a2" else "Registry hive in a shadow copy")
                cat = "hive"
            elif _SHADOW_DEVICE.search(text + " " + str(d)) or "globalroot" in str(d).lower():
                label, cat = "A path in a shadow copy", "path"
            else:
                label, cat = f"{e['provider']} {e['event_id']}", "other"
        if e["provider"] == "Microsoft-Windows-System-Restore" and d.get("ErrorCode") not in (None, "0x0", "0", 0):
            cat = "error"
        dev = _SHADOW_DEVICE.search(str(d))
        events.append({**rec(e), "time": e["time"], "channel": e["channel"], "provider": e["provider"], "event_id": e["event_id"],
                       "event": label, "category": cat, "device": f"HarddiskVolumeShadowCopy{dev.group(1)}" if dev else None,
                       "copy": event_copy.get(e["doc_id"]),
                       "volume": d.get("VolumeName"), "detail": _detail(e), "doc_id": e["doc_id"]})
    for r in recs.get("powershell:history_command", []):
        cmd = r["data"].get("command") or ""
        kind = _command_kind(cmd)
        if kind:
            commands.append({**rec(r), "time": None, "source": "PowerShell history (PSReadLine)", "command": cmd[:4000], "kind": kind[0],
                             "level": kind[1], "user": r.get("user"), "doc_id": None})
    rank = {"bad": 0, "warn": 1, "none": 2}
    commands.sort(key=lambda c: (rank.get(c["level"], 3), c["time"] is None, "" if c["time"] is None else c["time"]), reverse=False)

    # Prefetch: the tools that make, list and remove shadow copies.
    tools: dict[str, dict] = {}
    for r in recs.get("prefetch_metadata", []):
        exe = (r["data"].get("executable_name") or "").upper()
        if exe in TOOLS:
            t = tools.setdefault(exe, {"exe": exe, "what": TOOLS[exe], "run_count": 0, "runs": [], "files": 0})
            t["run_count"] += r["data"].get("run_count") or 0
            t["files"] += 1
    for r in recs.get("prefetch_run_event", []):
        exe = (r["data"].get("executable_name") or "").upper()
        if exe in tools and r["data"].get("run_timestamp"):
            tools[exe]["runs"].append(r["data"]["run_timestamp"])
    for t in tools.values():
        t["runs"] = sorted(set(t["runs"]), reverse=True)
        t["last_run"] = t["runs"][0] if t["runs"] else None

    # Settings.
    services = []
    for r in recs.get("windows_service", []):
        d = r["data"]
        name = (d.get("service_name") or "").lower()
        if name in SERVICES:
            services.append({**rec(r), "service": d.get("service_name"), "what": SERVICES[name], "start_type": d.get("start_type"),
                             "start_code": d.get("start_code"), "disabled": d.get("start_code") == 4,
                             "key": d.get("key_path"), "key_time": d.get("key_last_write_time")})
    services.sort(key=lambda s: list(SERVICES).index(s["service"].lower()))
    protected = []
    for r in recs.get("thirdparty:spp_licensing_clients", []):
        for v in r["data"].get("values") or []:
            if (v.get("name") or "").upper() == "{09F7EDC5-294E-4180-AF6A-FB0E6A0E9513}":
                for s in v.get("value") if isinstance(v.get("value"), list) else [v.get("value")]:
                    if s:
                        m = re.search(r"\(([A-Z])%3A\)", s, re.I)
                        protected.append({"volume": f"{m.group(1).upper()}:" if m else None, "value": s,
                                          "key_time": r["data"].get("key_last_write_time")})
    restore = (recs.get("thirdparty:system_restore_config") or [{"data": None}])[0]["data"]
    diag = []
    for r in recs.get("other:vss_diag_systemrestore", []):
        for v in r["data"].get("values") or []:
            diag.append({**rec(v), "name": v.get("name"), "time": _filetime(v.get("value")) if v.get("value_type") == "RegBin" else None,
                         "key_time": r["data"].get("key_last_write_time")})
    exclusions = []
    for r in recs.get("system_config:backup_restore_exclusion", []):
        d = r["data"]
        for x in d.get("entries") or []:
            vals = x.get("value") if isinstance(x.get("value"), list) else [x.get("value")]
            exclusions.append({"list": d.get("list_name"), "name": x.get("name"), "value": [v for v in vals if v],
                               "key_time": d.get("key_last_write_time")})

    live = [r for r in rows if r["level"] == "ok"]
    gone = [r for r in rows if r["level"] in ("bad", "warn")]
    return {
        "copies": rows, "stores": stores, "events": events[-EVENT_LIMIT:], "event_total": len(events),
        "commands": commands[:COMMAND_LIMIT], "tools": sorted(tools.values(), key=lambda t: t["exe"]),
        "services": services, "protected": protected, "restore": restore, "diag": diag, "exclusions": exclusions,
        "summary": {
            "present": len(live), "newest": max((r["created"] or r["store_created"] or "" for r in live), default=None) or None,
            "gone": len(gone), "deletion_events": sum(1 for e in events if e["category"] == "deleted"),
            "delete_commands": sum(1 for c in commands if c["level"] == "bad"),
            "create_commands": sum(1 for c in commands if c["level"] == "warn"),
            "path_events": sum(1 for e in events if e["category"] == "path"),
            "hive_events": sum(1 for e in events if e["category"] == "hive"),
            "disabled_services": [s["service"] for s in services if s["disabled"]],
            "mft_parsed": mft_parsed, "listed_events": bool(copies),
            "last_count": max(last_count.values(), key=lambda x: x["time"]) if last_count else None,
        },
    }


__all__ = ['shadow_copies_section', 'SHADOW_EVENTS', 'TOOLS']
