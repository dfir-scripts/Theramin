"""Host configuration: system, network, hosts file, security settings, audit policy, software, Group Policy, AD CS, web server files."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Optional
try:
    from theramin_core.core.parsers.webserver.iis_log_parser import WEB_DEFAULT_ROOTS, WEB_FILE, web_file_signals
except ImportError:  # installed in /opt/venv/bin beside the other th_ copies
    from th_iis_log_parser import WEB_DEFAULT_ROOTS, WEB_FILE, web_file_signals

from ._common import rec, _EPOCH, _dt, _first, _utc_time


# WEB_FILE, WEB_FAMILY, WEB_DEFAULT_ROOTS and web_file_signals(): iis_log_parser.py (its default window starts
# from the same files that stand out).
WEB_FILE_LIMIT = 500  # per root: every file with a signal, then the newest


def web_section(recs: dict) -> dict:
    """Each web root's status, and the web content files under it with what stands out about each."""
    data = recs.get("_web") or {"roots": [], "volumes": {}}
    volumes = data["volumes"]
    roots, files, seen = [], [], {}
    for r in data["roots"]:
        f = r.pop("found")
        key = (r["vol"], r["prefix"])
        if key in seen:  # e.g. InetStp's root and Default Web Site's: one row, both names
            seen[key]["also"].append(r["name"] + (f" {r['vdir']}" if r["vdir"] and r["vdir"] != "/" else ""))
            continue
        if r["vol"] is None:
            status = "path not worked out"
        elif r["vol"] not in volumes:
            status = "volume not processed" if r["vol"] else "no $MFT in the case"
        elif not f:
            status = "folder not found"
        else:
            status = "checked"
        if not r["listed"] and status != "checked":
            continue  # a default location that isn't there: nothing to say
        row = {**r, "status": status, "also": [], "entries": f["entries"] if f else 0, "files": f["files"] if f else 0,
               "web_files": len(f["web"]) if f else 0}
        seen[key] = row
        roots.append(row)
        if not f:
            continue
        drive = r["drive"] or "C:"
        rows = []
        for w, signals in zip(f["web"], web_file_signals(f["web"], f["files"], f["days"])):
            created = w["fn_created"] or w["si_created"]
            rows.append({"path": drive + "\\" + (w["full"] or "").replace("/", "\\"), "root": row["name"], "root_path": row["path"],
                         "volume": drive, "created": created, "si_created": w["si_created"], "fn_created": w["fn_created"],
                         "size": w["size"], "deleted": w["deleted"], "signals": signals})
        rows.sort(key=lambda x: (not x["signals"], -(_dt(x["created"]) or _EPOCH).timestamp()))
        files += rows[:WEB_FILE_LIMIT]
        row["listed_files"] = min(len(rows), WEB_FILE_LIMIT)
    return {"roots": roots, "files": files, "volumes": volumes, "from_records": any(r["listed"] for r in data["roots"])}


# Microsoft's fixed GUIDs for the two default GPOs ("Default Group Policy objects", MS-GPOL / AD docs).
DEFAULT_GPOS = {"{31b2f340-016d-11d2-945f-00c04fb984f9}": "Default Domain Policy",
                "{6ac1786c-016f-11d2-945f-00c04fb984f9}": "Default Domain Controllers Policy"}
GP_TEMPLATE_SECTIONS = {"privilege rights", "group membership", "registry values", "system access", "kerberos policy",
                        "event audit", "service general setting", "file security", "registry keys"}


def group_policy_section(recs: dict) -> dict:
    """GPOs and what they push: preference items (passwords first), scripts, files staged in SYSVOL,
    Registry.pol settings, security template entries; and the DNS Server's settings."""
    names: dict = {}
    for r in recs.get("other:group_policy_history", []):
        d = r["data"]
        if d.get("gpo_name") and d.get("display_name"):
            names.setdefault(d["gpo_name"].lower(), d["display_name"])
    gpos: dict = {}
    for r in recs.get("group_policy:gpo", []):
        d = r["data"]
        g = (d.get("gpo_guid") or "").lower()
        if d.get("display_name"):
            names.setdefault(g, d["display_name"])
        row = gpos.setdefault((d["source"], g), {"source": d["source"], "guid": d.get("gpo_guid"), "version": d.get("version"),
                                                 "modified": r["timestamp"], "folder": d.get("folder"), "items": 0})
        row["modified"] = row["modified"] or r["timestamp"]

    def name(guid):
        g = (guid or "").lower()
        return "Local Group Policy" if g == "local" else names.get(g) or DEFAULT_GPOS.get(g)

    def base(r):
        d = r["data"]
        gpos_row = gpos.get((d["source"], (d.get("gpo_guid") or "").lower()))
        if gpos_row is not None:
            gpos_row["items"] += 1
        return {"source": d["source"], "gpo": name(d.get("gpo_guid")), "guid": d.get("gpo_guid"), "scope": d.get("scope"),
                "path": d.get("path"), "modified": r["timestamp"]}

    prefs, passwords = [], []
    for r in recs.get("group_policy:preference", []):
        d = r["data"]
        props = d.get("properties") or {}
        row = {**base(r), "file": d.get("file"), "kind": d.get("kind"), "name": d.get("name"), "changed": d.get("changed"),
               "action": props.get("action"), "account": d.get("account"), "disabled": d.get("disabled"),
               "target": props.get("path") or props.get("targetPath") or props.get("key") or props.get("serviceName")
               or props.get("groupName") or props.get("newName") or props.get("dsn"),
               "commands": [" ".join(x for x in (c.get("command"), c.get("arguments")) if x) for c in d.get("commands") or []],
               "members": [m.get("name") or m.get("sid") for m in d.get("members") or []],
               "details": {k: v for k, v in props.items() if v not in (None, "") and k not in ("action",)}}
        if d.get("cpassword"):
            passwords.append({**rec(r), **row, "password": d.get("password"), "decrypted": d.get("password") is not None})
        prefs.append(row)
    scripts = [{**base(r), "phase": r["data"].get("phase"), "kind": r["data"].get("kind"), "order": r["data"].get("order"),
                "cmdline": r["data"].get("cmdline"), "parameters": r["data"].get("parameters")}
               for r in recs.get("group_policy:script", [])]
    files = [{**base(r), "name": r["data"].get("name"), "extension": r["data"].get("extension"), "size": r["data"].get("size"),
              "in_gpo": r["data"].get("in_gpo"), "text": r["data"].get("text"), "truncated": r["data"].get("text_truncated")}
             for r in recs.get("group_policy:file", [])]
    registry = [{**base(r), "key": r["data"].get("key"), "value": r["data"].get("value"), "type": r["data"].get("type"),
                 "data": r["data"].get("data")} for r in recs.get("group_policy:registry_policy", [])]
    template = [{**base(r), "section": r["data"].get("section"), "key": r["data"].get("key"), "value": r["data"].get("value")}
                for r in recs.get("group_policy:security_template", [])
                if (r["data"].get("section") or "").lower() in GP_TEMPLATE_SECTIONS]
    for r in recs.get("group_policy:audit_policy", []):
        base(r)
    dns = None
    params = recs.get("dns_server:parameters", [])
    if params:
        d = params[0]["data"]
        logrec = (recs.get("dns_server:debug_log") or [{"data": {}}])[0]["data"]
        dns = {"values": d.get("values") or {}, "plugin_dll": d.get("server_level_plugin_dll"), "key_time": d.get("key_last_write_time"),
               "log": {k: logrec.get(k) for k in ("log_path_as_written", "configured", "log_level", "found", "size", "modified",
                                                  "creation_line", "first_entry", "last_entry")}}
    rows = sorted(gpos.values(), key=lambda g: (g["source"], g["guid"] or ""))
    for g in rows:
        g["name"] = name(g["guid"])
    return {"gpos": rows, "passwords": passwords, "preferences": prefs, "scripts": scripts, "files": files,
            "registry": registry, "template": template, "dns": dns}


ADCS_LIMIT = 2000


def adcs_section(recs: dict) -> dict:
    """AD CS requests, newest first, with what stands out: a certificate naming another account in its UPN
    (a requester enrolling for someone else -- the ESC1 pattern), a request made on someone's behalf, and the
    CA's refusals and revocations."""
    rows = []
    for r in recs.get("adcs:request", []):
        d = r["data"]
        c = d.get("certificate") or {}
        requester = d.get("requester_name") or ""
        who = requester.split("\\")[-1].lower()
        notes = []
        others = [u for u in c.get("san_upn") or [] if u.split("@")[0].lower() != who]
        if others and who:
            notes.append("UPN names another account")
        if d.get("caller_name") and d["caller_name"].lower() != requester.lower():
            notes.append("on behalf of")
        if d.get("disposition_name") in ("denied", "error", "revoked"):
            notes.append(d["disposition_name"])
        rows.append({**rec(r), "ca": d.get("ca"), "request_id": d.get("request_id"), "submitted": d.get("submitted"), "resolved": d.get("resolved"),
                     "requester": requester, "caller": d.get("caller_name"), "template": d.get("template"),
                     "disposition": d.get("disposition_name") or d.get("disposition"), "message": d.get("disposition_message"),
                     "subject": c.get("subject") or d.get("request_common_name"), "upn": c.get("san_upn") or [],
                     "dns": c.get("san_dns") or [], "eku": c.get("eku") or [], "not_after": c.get("not_after"),
                     "serial": c.get("serial"), "revoked": d.get("revoked"), "revoked_reason": d.get("revoked_reason_name"),
                     "attributes": d.get("request_attributes") or {}, "notes": notes})
    rows.sort(key=lambda x: (not x["notes"], -(_dt(x["submitted"]) or _EPOCH).timestamp()))
    return {"requests": rows[:ADCS_LIMIT], "total": len(rows), "cas": sorted({x["ca"] for x in rows if x["ca"]})}


def _list(v) -> list:
    if v is None:
        return []
    items = v if isinstance(v, list) else [v]
    return [x for x in items if x not in (None, "", "0.0.0.0")]


def _offset(bias) -> Optional[str]:
    """Windows bias (minutes, UTC = local + bias) as UTC±hh:mm."""
    if not isinstance(bias, int):
        return None
    if bias > 0x7FFFFFFF:  # a LONG stored as REG_DWORD
        bias -= 1 << 32
    m = -bias
    return f"UTC{'+' if m >= 0 else '-'}{abs(m) // 60:02d}:{abs(m) % 60:02d}"


# Events within this long after ShutdownTime belong to that shutdown: its last, Kernel-General 13, is logged about a
# second after it (testpc01: 06:54:49 -> 06:54:50); the next boot came 31 s later there.
SHUTDOWN_GRACE_SECONDS = 15
# (channel, provider, event ID, label) the note names when one is later than ShutdownTime
_BOOT = ("System", "Microsoft-Windows-Kernel-General", 12, "Kernel-General 12 (boot)")
_UNCLEAN = (("System", "Microsoft-Windows-Kernel-Power", 41, "Kernel-Power 41 (restarted without a clean shutdown)"),
            ("System", "EventLog", 6008, "EventLog 6008 (the previous shutdown was unexpected)"))
_SHUTDOWN_EVENTS = (("System", "Microsoft-Windows-Kernel-General", 13, "Kernel-General 13 (OS shutdown)"),
                    ("System", "User32", 1074, "User32 1074 (shutdown or restart requested)"),
                    ("System", "EventLog", 6006, "EventLog 6006 (event log stopped)"))


def after_shutdown(recs: dict, shutdown: Optional[str]) -> Optional[dict]:
    """When the event logs run on past ShutdownTime (the last clean shutdown, not the last time the machine was on):
    {"last_event", "last_boot", "unclean": [{"event", "last"}], "later_shutdown": [...]}, from each event type's last
    time. None when they don't, or there is no ShutdownTime or no event log."""
    end = _dt(shutdown)
    types = recs.get("_event_types", [])
    if end is None or not types:
        return None
    timed = [(t, _dt(t.get("last"))) for t in types]
    timed = [(t, d) for t, d in timed if d is not None]
    if not timed:
        return None
    last_t, last = max(timed, key=lambda x: x[1])
    if (last - end).total_seconds() <= SHUTDOWN_GRACE_SECONDS:
        return None

    def later(spec):
        channel, provider, eid, label = spec
        hits = [d for t, d in timed if t.get("event_id") == eid and t.get("channel") == channel
                and t.get("provider") == provider and (d - end).total_seconds() > SHUTDOWN_GRACE_SECONDS]
        return {"event": label, "last": max(hits).strftime("%Y-%m-%dT%H:%M:%SZ")} if hits else None

    boot = later(_BOOT)
    return {"last_event": last.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "last_event_type": f"{last_t.get('channel')} {last_t.get('provider')} {last_t.get('event_id')}",
            "last_boot": boot["last"] if boot else None,
            "unclean": [x for x in map(later, _UNCLEAN) if x],
            "later_shutdown": [x for x in map(later, _SHUTDOWN_EVENTS) if x]}


# Kernel-Boot 27's BootType
BOOT_TYPES = {0: "full boot", 1: "fast startup (a hibernated kernel resumed)", 2: "resumed from hibernation"}
# A Kernel-Boot 27 this long after Kernel-General 12 is the same boot's (1 ms apart on every boot seen); a Kernel-Power
# 41 / EventLog 6008 this long after a boot reports on the run before it (5 s and 9 s after on testpc01).
BOOT_EVENT_SECONDS = 120
# A User32 1074 this long before Kernel-General 13 requested that shutdown (seconds to a minute; 6 s on testpc01).
SHUTDOWN_REQUEST_SECONDS = 600
POWER_RUN_LIMIT = 300
POWER_SLEEP_LIMIT = 50


def _event_time(v) -> Optional[str]:
    """An event data time ("2025-05-18T17:34:40.500000Z", 7 digits too) as seconds UTC."""
    d = _dt(re.sub(r"(\.\d{6})\d+", r"\1", v)) if isinstance(v, str) else None
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def _systemtime_utc(binary) -> Optional[str]:
    """EventLog 6008's Binary: two SYSTEMTIMEs, local then UTC (TESTFS01: 11:26:10 AM local, 15:26:10 UTC)."""
    try:
        b = bytes.fromhex(binary)[16:32]
        y, mo, _dow, d, h, mi, sec, _ms = (int.from_bytes(b[i:i + 2], "little") for i in range(0, 16, 2))
        return datetime(y, mo, d, h, mi, sec).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return None


def _unclean(e: dict) -> dict:
    d = e["data"]
    if e["event_id"] == 41:
        notes = []
        code = _int_or_none(d.get("BugcheckCode"))
        if code:
            notes.append(f"bugcheck 0x{code:x}")
        if _int_or_none(d.get("PowerButtonTimestamp")):
            notes.append("power button held")
        if _int_or_none(d.get("SleepInProgress")):
            notes.append("while going to sleep")
        return {"time": e["time"], "event": "Kernel-Power 41", "doc_id": e["doc_id"],
                "detail": "; ".join(notes) or "restarted without a clean shutdown"}
    text = (d.get("Data") or {}).get("#text") if isinstance(d.get("Data"), dict) else None
    local = " ".join(x.replace("\u200e", "") for x in text[:2]) if isinstance(text, list) and len(text) >= 2 else None
    at = _systemtime_utc(d.get("Binary"))
    return {"time": e["time"], "event": "EventLog 6008", "doc_id": e["doc_id"], "stopped": at,
            "detail": f"the previous shutdown, at {at or local or '?'}, was unexpected"
                      + (f" ({local} local)" if at and local else "")}


def _int_or_none(v) -> Optional[int]:
    try:
        return int(v, 0) if isinstance(v, str) else (int(v) if v is not None and not isinstance(v, bool) else None)
    except ValueError:
        return None


def _secs(a: Optional[str], b: Optional[str]) -> Optional[int]:
    da, db = _dt(a), _dt(b)
    return int((db - da).total_seconds()) if da and db else None


def power_history(recs: dict) -> Optional[dict]:
    """The System log's starts and stops as runs, newest first: each Kernel-General 12 starts one (its StartTime,
    Kernel-Boot 27's boot type), Kernel-General 13 ends it cleanly (its StopTime; the User32 1074 before it says who
    asked and why), a Kernel-Power 41 / EventLog 6008 just after the next boot says it ended without one; sleeps
    (Power-Troubleshooter 1, else Kernel-Power 42) are counted in the run. With no Kernel-General 13, EventLog 6006
    ends a run cleanly; the last run, with neither, the registry's ShutdownTime when it is later than the boot. With the fast-startup setting
    (SYSTEM Session Manager\\Power HiberbootEnabled). None without any such event."""
    events = recs.get("_power_events") or []
    if not events:
        return None
    runs: list[dict] = []
    cur: Optional[dict] = None
    request: Optional[dict] = None
    troubleshooter = any(x["provider"] == "Microsoft-Windows-Power-Troubleshooter" for x in events)

    def new_run(boot=None, e=None):
        return {"boot": boot, "boot_doc": e["doc_id"] if e else None, "boot_type": None, "safe_mode": None,
                "shutdown": None, "shutdown_doc": None, "shutdown_event": None, "end": None, "requested": None, "unclean": [], "sleeps": [], "sleep_count": 0,
                "first_event": e["time"] if e else None, "last_event": e["time"] if e else None}

    for e in events:
        prov, eid, d = e["provider"], e["event_id"], e["data"]
        if prov == "Microsoft-Windows-Kernel-General" and eid == 12:
            if cur is not None and cur["end"] is None:
                cur["end"] = "no_shutdown"
            cur = new_run(_event_time(d.get("StartTime")) or e["time"], e)
            mode = _int_or_none(d.get("BootMode"))
            cur["safe_mode"] = bool(mode) if mode is not None else None
            runs.append(cur)
            request = None
            continue
        if cur is None:  # the log starts while Windows was running
            cur = new_run()
            cur["first_event"] = e["time"]
            runs.append(cur)
        cur["last_event"] = e["time"]
        since_boot = _secs(cur["boot"], e["time"]) if cur["boot"] else None
        if prov == "Microsoft-Windows-Kernel-Boot" and eid == 27:
            if since_boot is not None and since_boot <= BOOT_EVENT_SECONDS and cur["boot_type"] is None:
                bt = _int_or_none(d.get("BootType"))
                cur["boot_type"] = BOOT_TYPES.get(bt, f"boot type {bt}") if bt is not None else None
        elif (prov, eid) in (("Microsoft-Windows-Kernel-Power", 41), ("EventLog", 6008)):
            u = _unclean(e)
            before = runs[-2] if len(runs) > 1 and runs[-1] is cur and since_boot is not None \
                and since_boot <= BOOT_EVENT_SECONDS else None
            if before is not None:
                before["unclean"].append(u)
                if before["end"] in (None, "no_shutdown"):
                    before["end"] = "unclean"
                if u.get("stopped") and not before["shutdown"]:
                    before["shutdown"] = u["stopped"]
            else:
                cur["unclean"].append(u)
        elif prov == "User32" and eid == 1074:
            request = {"time": e["time"], "process": d.get("param1"), "reason": d.get("param3"),
                       "action": d.get("param5"), "comment": d.get("param6") or None, "user": d.get("param7"),
                       "doc_id": e["doc_id"]}
            cur["requested"] = request
        elif prov == "Microsoft-Windows-Kernel-General" and eid == 13:
            cur["shutdown"] = _event_time(d.get("StopTime")) or e["time"]
            cur["shutdown_doc"], cur["shutdown_event"] = e["doc_id"], "Kernel-General 13"
            cur["end"] = "clean"
            if request and (_secs(request["time"], e["time"]) or 0) > SHUTDOWN_REQUEST_SECONDS:
                cur["requested"] = None
        elif prov == "EventLog" and eid == 6006 and cur["end"] is None:  # a stop with no Kernel-General 13 after it
            cur["shutdown"], cur["shutdown_doc"], cur["shutdown_event"] = e["time"], e["doc_id"], "EventLog 6006"
            cur["end"] = "clean"
        elif prov == "Microsoft-Windows-Power-Troubleshooter" and eid == 1:
            cur["sleep_count"] += 1
            if len(cur["sleeps"]) < POWER_SLEEP_LIMIT:
                cur["sleeps"].append({"sleep": _event_time(d.get("SleepTime")), "wake": _event_time(d.get("WakeTime")),
                                      "doc_id": e["doc_id"]})
        elif prov == "Microsoft-Windows-Kernel-Power" and eid == 42 and not troubleshooter:
            cur["sleep_count"] += 1
    if cur is not None and cur["end"] is None:
        registry = _first(recs, "system_config:shutdown_timestamp").get("shutdown_time")
        if registry and cur["boot"] and (_secs(cur["boot"], registry) or 0) > 0:
            cur["shutdown"], cur["shutdown_event"], cur["end"] = _event_time(registry), "registry ShutdownTime", "clean"
        else:
            cur["end"] = "running"  # still running when the System log ends
    for r in runs:
        r["up_seconds"] = _secs(r["boot"], r["shutdown"]) if r["boot"] and r["shutdown"] else None
    boots = [r for r in runs if r["boot"]]
    last = boots[-1] if boots else None
    power = _first(recs, "system_config:power_configuration")
    total = len(runs)
    return {
        "last_boot": {"time": last["boot"], "type": last["boot_type"], "doc_id": last["boot_doc"],
                      "safe_mode": last["safe_mode"]} if last else None,
        "runs": runs[::-1][:POWER_RUN_LIMIT], "total_runs": total, "boots": len(boots),
        "clean": sum(r["end"] == "clean" for r in runs), "unclean": sum(r["end"] == "unclean" for r in runs),
        "no_shutdown": sum(r["end"] == "no_shutdown" for r in runs),
        "fast_startup": {"hiberboot_enabled": _int_or_none(power.get("HiberbootEnabled")),
                         "hibernate_enabled": _int_or_none(power.get("HibernateEnabled")),
                         "hibernate_enabled_default": _int_or_none(power.get("HibernateEnabledDefault"))} if power else None,
        # Windows writes Session Manager\\Power at each boot (the last boot's second on five real hives)
        "power_key_written": power.get("hiberboot_key_last_write_time") if power else None,
        "fast_startup_boots": sum(1 for r in runs if r["boot_type"] and r["boot_type"] != BOOT_TYPES[0]),
        "log_start": events[0]["time"], "log_end": events[-1]["time"],
    }


def system_section(recs: dict) -> dict:
    os_ = _first(recs, "software:os_version")
    ident = _first(recs, "network:computer_name")
    tz = _first(recs, "system_config:timezone")
    last = _first(recs, "security:last_logged_on_user")
    build = os_.get("CurrentBuild") or os_.get("CurrentBuildNumber")
    if build and os_.get("UBR") is not None:
        build = f"{build}.{os_['UBR']}"
    previous = sorted(({
        "product": r["data"].get("product_name"), "build": r["data"].get("current_build"),
        "release": r["data"].get("release_id"), "installed": r["data"].get("install_time") or r["data"].get("install_date"),
        "replaced_local": r["data"].get("updated_on"), "build_lab": r["data"].get("build_lab"),
    } for r in recs.get("system_config:source_os", [])), key=lambda x: x["installed"] or "")
    return {
        "computer_name": ident.get("ComputerName"), "hostname": ident.get("Hostname"), "domain": ident.get("Domain"),
        "os": os_.get("ProductName"), "edition": os_.get("EditionID"),
        "version": os_.get("DisplayVersion") or os_.get("ReleaseId") or os_.get("CSDVersion"),
        "build": build, "build_lab": os_.get("BuildLabEx") or os_.get("BuildLab"),
        "installed": os_.get("install_time_iso") or os_.get("install_date_iso"),
        "registered_owner": os_.get("RegisteredOwner"), "registered_organization": os_.get("RegisteredOrganization"),
        "time_zone": tz.get("TimeZoneKeyName") or tz.get("StandardName"),
        "utc_offset": _offset(tz.get("Bias")), "active_offset": _offset(tz.get("ActiveTimeBias")),
        "last_shutdown": _first(recs, "system_config:shutdown_timestamp").get("shutdown_time"),
        "after_shutdown": after_shutdown(recs, _first(recs, "system_config:shutdown_timestamp").get("shutdown_time")),
        "power": power_history(recs),
        "last_logged_on_user": last.get("LastLoggedOnUser") or last.get("LastLoggedOnSAMUser"),
        "last_logged_on_display": last.get("LastLoggedOnDisplayName"),
        "last_logged_on_sid": last.get("LastLoggedOnUserSID"),
        "last_logged_on_time": last.get("key_last_write_time"),
        "previous_os": previous,
    }


def network_section(recs: dict) -> dict:
    cards = {(r["data"].get("ServiceName") or "").lower(): r["data"].get("Description")
             for r in recs.get("network:network_card", [])}
    setup = {(r["data"].get("interface_guid") or "").lower(): r["data"] for r in recs.get("network:interface_setup", [])}
    interfaces = []
    for r in recs.get("network:tcpip_interface", []):
        d = r["data"]
        if d.get("subkey"):  # per-network history under the interface
            continue
        guid = (d.get("interface_guid") or "").lower()
        dhcp = d.get("EnableDHCP") == 1
        ips = _list(d.get("DhcpIPAddress") if dhcp else d.get("IPAddress")) or _list(d.get("IPAddress"))
        interfaces.append({**rec(r), 
            "description": cards.get(guid) or (setup.get(guid) or {}).get("if_description"),
            "alias": (setup.get(guid) or {}).get("if_alias"), "guid": d.get("interface_guid"),
            "dhcp": dhcp, "ip": ips, "subnet": _list(d.get("DhcpSubnetMask") if dhcp else d.get("SubnetMask")),
            "gateway": _list(d.get("DhcpDefaultGateway") if dhcp else d.get("DefaultGateway")),
            "dns": _list(d.get("NameServer")) or _list(d.get("DhcpNameServer")),
            "dhcp_server": d.get("DhcpServer") if dhcp else None,
            "domain": d.get("Domain") or d.get("DhcpDomain"), "ssid": d.get("dhcp_network_hint_ssid"),
            "key_time": d.get("key_last_write_time"),
        })
    signatures = {(r["data"].get("ProfileGuid") or "").lower(): r["data"] for r in recs.get("network:signature", [])}
    category = {0: "Public", 1: "Private", 2: "Domain"}
    profiles = []
    for r in recs.get("network:profile", []):
        d = r["data"]
        sig = signatures.get((d.get("profile_guid") or "").lower(), {})
        profiles.append({**rec(r), 
            "name": d.get("ProfileName"), "description": d.get("Description"), "type": d.get("type"),
            "category": category.get(d.get("Category"), d.get("Category")), "managed": d.get("Managed"),
            "dns_suffix": sig.get("DnsSuffix"), "gateway_mac": d.get("DefaultGatewayMac") or sig.get("DefaultGatewayMac"),
            "created": _utc_time(r, "DateCreated"), "created_local": d.get("DateCreated"),
            "last_connected": _utc_time(r, "DateLastConnected"), "last_connected_local": d.get("DateLastConnected"),
            "key_time": d.get("key_last_write_time"),
        })
    profiles.sort(key=lambda p: p["last_connected_local"] or "", reverse=True)
    return {"interfaces": interfaces, "profiles": profiles}


HOSTS_ENTRY_LIMIT = 5000  # a blocklist hosts file runs to 100K+ names: the active file's first, then the others'


def hosts_file_section(recs: dict) -> dict:
    """The hosts files (the one Windows reads first) with every mapping, and SYSTEM's DataBasePath (the folder Windows reads
    hosts from)."""
    db = (recs.get("hosts_file:database_path") or [{"data": None}])[0]["data"]
    files = sorted((dict(r["data"]) for r in recs.get("hosts_file:file", [])), key=lambda f: (not f.get("active"), f.get("path") or ""))
    entries = [{k: r["data"].get(k) for k in ("path", "file", "active", "line", "ip", "hostname", "alias", "comment", "address_kind",
                                                 "text", "notes")} for r in recs.get("hosts_file:entry", [])]
    entries.sort(key=lambda e: (not e["active"], e["path"] or "", e["line"] or 0))
    return {"database_path": db, "files": files, "entries": entries[:HOSTS_ENTRY_LIMIT], "total": len(entries)}


def _setting(area: str, name: str, value, meaning: Optional[str], d: dict, note: Optional[str] = None) -> dict:
    return {"area": area, "setting": name, "value": value, "meaning": meaning, "note": note,
            "key": d.get("key_path"), "key_time": d.get("key_last_write_time")}


def _on_off(v, on="Enabled", off="Disabled") -> Optional[str]:
    if v is None:
        return None
    try:
        return on if int(v) != 0 else off
    except (TypeError, ValueError):
        return None


def security_section(recs: dict) -> list[dict]:
    out = []
    # The Group Policy value, when set, overrides the local one.
    policy = next((r["data"] for r in recs.get("security:terminal_services_policy", [])
                   if r["data"].get("fDenyTSConnections") is not None), None)
    ts = _first(recs, "security:terminal_server")
    if ts:
        deny = ts.get("fDenyTSConnections")
        out.append(_setting("Remote Desktop", "fDenyTSConnections", deny,
                            {0: "Connections allowed", 1: "Connections denied"}.get(deny), ts,
                            "RDP enabled" if deny == 0 and policy is None else None))
    if policy:
        deny = policy["fDenyTSConnections"]
        out.append(_setting("Remote Desktop", "fDenyTSConnections (policy)", deny,
                            {0: "Connections allowed (overrides local)", 1: "Connections denied (overrides local)"}.get(deny),
                            policy, "RDP enabled by policy" if deny == 0 else None))
    rdp = _first(recs, "security:rdp_tcp")
    if rdp:
        out.append(_setting("Remote Desktop", "PortNumber", rdp.get("PortNumber"), None, rdp,
                            "non-default port" if rdp.get("PortNumber") not in (None, 3389) else None))
        out.append(_setting("Remote Desktop", "UserAuthentication", rdp.get("UserAuthentication"),
                            {0: "NLA not required", 1: "NLA required"}.get(rdp.get("UserAuthentication")), rdp))
    uac = _first(recs, "security:uac_configuration")
    if uac:
        out.append(_setting("UAC", "EnableLUA", uac.get("EnableLUA"), _on_off(uac.get("EnableLUA"), "UAC on", "UAC off"),
                            uac, "UAC off" if uac.get("EnableLUA") == 0 else None))
        cpba = uac.get("ConsentPromptBehaviorAdmin")
        out.append(_setting("UAC", "ConsentPromptBehaviorAdmin", cpba, {
            0: "Elevate without prompting", 1: "Credentials on secure desktop", 2: "Consent on secure desktop",
            3: "Credentials", 4: "Consent", 5: "Consent for non-Windows binaries"}.get(cpba), uac,
            "admins elevate silently" if cpba == 0 else None))
        latfp = uac.get("LocalAccountTokenFilterPolicy")
        out.append(_setting("UAC", "LocalAccountTokenFilterPolicy", latfp,
                            {0: "Remote local admins filtered", 1: "Remote local admins get a full token"}.get(latfp)
                            or ("Not set (filtered)" if latfp is None else None), uac,
                            "remote local admin not filtered" if latfp == 1 else None))
    lsa = _first(recs, "security:lsa")
    if lsa:
        ppl = lsa.get("RunAsPPL")
        out.append(_setting("LSA", "RunAsPPL", ppl, "Not set" if ppl is None else _on_off(ppl, "LSA protection on", "LSA protection off"), lsa))
    wd = _first(recs, "security:wdigest_configuration")
    if wd:
        v = wd.get("UseLogonCredential")
        out.append(_setting("WDigest", "UseLogonCredential", v,
                            {0: "No cleartext credentials in memory", 1: "Cleartext credentials kept in memory"}.get(v), wd,
                            "WDigest cleartext on" if v == 1 else None))
    for at, scope in (("security:defender_policy", "policy"), ("security:defender_realtime_protection_policy", "policy")):
        for r in recs.get(at, []):
            d = r["data"]
            for name in ("DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring",
                         "DisableOnAccessProtection", "DisableScanOnRealtimeEnable"):
                if d.get(name) is not None:
                    out.append(_setting("Defender", f"{name} ({scope})", d[name], _on_off(d[name], "Disabled", "Not disabled"),
                                        d, "Defender component disabled" if _on_off(d[name]) == "Enabled" else None))
    for r in recs.get("security:defender_setting", []):
        d = r["data"]
        values = d.get("values") if isinstance(d.get("values"), dict) else {}
        where = d.get("scope") or "local"
        if d.get("subkey"):
            where += f", {d['subkey']}"
        for name in ("DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring", "TamperProtection"):
            if values.get(name) is None:
                continue
            if name == "TamperProtection":
                out.append(_setting("Defender", f"{name} ({where})", values[name], None, d))
            else:
                out.append(_setting("Defender", f"{name} ({where})", values[name],
                                    _on_off(values[name], "Disabled", "Not disabled"), d,
                                    "Defender component disabled" if _on_off(values[name]) == "Enabled" else None))
    exclusions = recs.get("security:defender_exclusion", [])
    for r in exclusions:
        d = r["data"]
        out.append(_setting("Defender", f"Exclusion ({d.get('exclusion_type')})", d.get("excluded_value"), None, d,
                            "exclusion"))
    for r in recs.get("security:powershell_logging_policy", []):
        d = r["data"]
        out.append(_setting("PowerShell", d.get("log_type") or "logging", d.get("enabled"),
                            "Enabled" if d.get("enabled") else "Not enabled", d))
    for r in recs.get("security:powershell_execution_policy", []):
        d = r["data"]
        out.append(_setting("PowerShell", "ExecutionPolicy", d.get("ExecutionPolicy"), None, d))
    return out


def software_section(recs: dict) -> dict:
    scope_names = {"HKLM": "Machine", "HKLM_WOW6432Node": "Machine (32-bit)"}
    programs = []
    for r in recs.get("software:installed_program", []):
        d = r["data"]
        hive = d.get("hive")
        programs.append({**rec(r), 
            "name": d.get("DisplayName"), "key": d.get("product_key"), "version": d.get("DisplayVersion"),
            "publisher": d.get("Publisher"),
            "installed": d.get("install_date_iso") or d.get("InstallDate"),
            "scope": scope_names.get(hive) or (f"User: {r['user']}" if hive == "HKCU" and r.get("user") else hive),
            "location": d.get("InstallLocation"), "uninstall": d.get("UninstallString"),
            "key_time": d.get("key_last_write_time"),
        })
    msi = [{**rec(r), "name": r["data"].get("product_name"), "product_code": r["data"].get("product_code"),
            "package": r["data"].get("package_name"), "source": r["data"].get("last_used_source"),
            "key_time": r["data"].get("key_last_write_time")} for r in recs.get("software:msi_product", [])]
    amcache = []
    for r in recs.get("amcache:application", []):
        d = r["data"]
        other = d.get("other_values") if isinstance(d.get("other_values"), dict) else {}
        amcache.append({**rec(r), 
            "name": d.get("name"), "version": d.get("version"), "publisher": d.get("publisher"),
            "source": other.get("Source"), "installed": d.get("install_time") or d.get("msi_install_time")
            or d.get("install_date") or d.get("msi_install_date"),
            "inbox": other.get("InboxModernApp") == 1, "root": other.get("RootDirPath"),
            "key_time": d.get("key_last_write_time"),
        })
    appx = appx_rows(recs)
    for rows in (programs, msi, amcache, appx):
        rows.sort(key=lambda x: ((x.get("name") or "~").lower(), x.get("version") or ""))
    return {"programs": programs, "msi": msi, "amcache": amcache, "appx": appx}


def appx_rows(recs: dict) -> list[dict]:
    """Store and AppX apps (th_appx_parser.py): a row per main or framework package from StateRepository-Machine.srd,
    with how it came, its users and install times; without the database, a row per package and user from SOFTWARE's
    AppxAllUserStore (registered for that user, key last written)."""
    rows = []
    for r in recs.get("appx:package", []):
        d = r["data"]
        types = d.get("package_type") or []
        if not ({"Main", "Framework"} & set(types)):
            continue   # resource and bundle packages: parts of an app, listed with it in the JSONL
        users = d.get("users") or []
        times = sorted(u["install_time"] for u in users if u.get("install_time"))
        display = d.get("display_name")
        rows.append({**rec(r),
            "name": display if display and not display.startswith("ms-resource:") else d.get("name"),
            "package": d.get("name"), "version": d.get("version"), "how": d.get("how"), "origin": d.get("origin"),
            "framework": "Main" not in types, "provisioned": d.get("provisioned"),
            "publisher": d.get("publisher_display_name") if not str(d.get("publisher_display_name") or "").startswith("ms-resource:")
            else d.get("publisher"),
            "users": [{"user": u.get("user"), "sid": u.get("sid"), "installed": u.get("install_time"),
                       "in_profile_list": u.get("in_profile_list")} for u in users],
            "first_installed": times[0] if times else None, "last_installed": times[-1] if times else None,
            "location": d.get("install_location"), "full_name": d.get("full_name"), "source": "StateRepository",
        })
    if rows:
        return rows
    for r in recs.get("appx:user_registered", []):   # a collection without the database: the registry's lists
        d = r["data"]
        if d.get("resource_id") and d["resource_id"] != "~":
            continue   # resource packages (split.scale-100 ...)
        rows.append({**rec(r), "name": d.get("name"), "package": d.get("name"), "version": d.get("version"),
            "how": "Provisioned" if d.get("provisioned") else "Registered for the user",
            "origin": None, "framework": False, "provisioned": d.get("provisioned"), "publisher": None,
            "users": [{"user": r.get("user"), "sid": d.get("sid"), "installed": None,
                       "in_profile_list": d.get("in_profile_list")}],
            "first_installed": None, "last_installed": None, "key_time": d.get("key_last_write_time"),
            "location": (d.get("values") or {}).get("Path"), "full_name": d.get("full_name"), "source": "AppxAllUserStore",
        })
    return rows


def audit_section(recs: dict) -> dict:
    items = recs.get("security:audit_policy", [])
    if not items:
        return {"settings": [], "key_time": None}
    d = items[0]["data"]
    return {"settings": [{"category": s.get("category"), "subcategory": s.get("subcategory"), "setting": s.get("setting")}
                         for s in d.get("settings") or []],
            "key_time": d.get("key_last_write_time"), "raw_length": d.get("raw_length")}


__all__ = [
    'ADCS_LIMIT',
    'DEFAULT_GPOS',
    'GP_TEMPLATE_SECTIONS',
    'HOSTS_ENTRY_LIMIT',
    'WEB_FILE_LIMIT',
    '_list',
    '_offset',
    '_on_off',
    '_setting',
    'adcs_section',
    'audit_section',
    'group_policy_section',
    'hosts_file_section',
    'network_section',
    'security_section',
    'software_section',
    'appx_rows',
    'system_section',
    'web_section',
]
