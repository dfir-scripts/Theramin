"""Accounts & access: users and groups, logons, logon sessions, credentials, Remote Desktop, SSH, USB, web server logs."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional

from ._common import (
    rec,
    ACCOUNT_EVENTS, DOMAIN_SID, LSM, RCM, RDPCLIENT, RDPCORE, SYSMON_CHANNEL, _EPOCH, _dt, _event_reference, _int,
    _is_system_account, _match_event, _resolver, _tie, _utc_time,
)


def _hex(value) -> int:
    """A logon ID ("0x22ecca") as a number for sorting; not one sorts last."""
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return 1 << 64


def web_logs_section(recs: dict) -> dict:
    """Where the web server's logs are (configured, and found by name in each volume's $MFT), what iis_logs read
    and in which window, requests per site and day, and the requests kept."""
    data = recs.get("_weblogs") or {"mft_logs": [], "folder_files": {}, "requests": [], "requests_total": 0}
    volumes = (recs.get("_web") or {}).get("volumes") or {}
    runs = [r["data"] for r in recs.get("iis_log_run", [])]
    folders = []
    for at, rs in sorted(recs.items()):
        if not at.startswith("web_log:"):
            continue
        for r in rs:
            d = r["data"]
            drive = d.get("drive")
            vol = None if not drive else ("" if drive == (d.get("system_drive") or "C:") else drive)
            prefix = (d.get("volume_path") or "").lower()
            ff = data["folder_files"].get(f"{vol}|{prefix}") if vol is not None else None
            if vol is None:
                status = "path not worked out"
            elif vol not in volumes:
                status = "volume not processed" if vol else "no $MFT in the case"
            elif d.get("enabled") is False or (d.get("log_target") or "File") == "ETW":
                status = "logging off" if d.get("enabled") is False else "ETW only (no files)"
            else:
                status = "files found" if ff else "no log files"
            folders.append({**rec(r), "source": d.get("source"), "name": d.get("name"), "site_id": d.get("site_id"), "path": d.get("path") or d.get("path_as_written"),
                            "drive": drive, "status": status, "files": (ff or {}).get("files", 0), "size": (ff or {}).get("size"),
                            "period": d.get("period"), "log_format": d.get("log_format"), "configured": True, "_vol": vol, "_prefix": prefix})
    # Log files by name: under a configured folder (its first and last times), or a folder nothing configures.
    elsewhere: dict = defaultdict(lambda: {"files": 0, "deleted": 0, "size": 0})
    for f in data["mft_logs"]:
        p = f["path"].lower()
        row = next((x for x in folders if x["_vol"] == f["vol"] and p.startswith(x["_prefix"] + "\\")), None)
        if row is None:
            e = elsewhere[(f["vol"], f["path"].rsplit("\\", 1)[0] if "\\" in f["path"] else "")]
            e["files"] += 1
            e["deleted"] += f["deleted"]
            e["size"] += f["size"] or 0
            continue
        row["deleted"] = row.get("deleted", 0) + f["deleted"]
        row["first"] = min(filter(None, [row.get("first"), f["created"]]), default=None)
        row["last"] = max(filter(None, [row.get("last"), f["modified"]]), default=None)
    system = next((r["data"].get("system_drive") for rs in recs.values() if isinstance(rs, list) for r in rs
                   if isinstance(r, dict) and isinstance(r.get("data"), dict) and r["data"].get("system_drive")), None) or "C:"
    for (vol, parent), e in sorted(elsewhere.items()):
        folders.append({"source": "found", "name": None, "site_id": None, "path": (vol or system) + "\\" + parent, "drive": vol or system,
                        "status": "not in the configuration", "files": e["files"], "size": e["size"], "deleted": e["deleted"],
                        "configured": False, "_vol": vol, "_prefix": parent.lower()})
    for f in folders:
        f.pop("_vol"), f.pop("_prefix")
    files, days = [], defaultdict(lambda: {"requests": 0, "kept": 0, "4xx": 0, "5xx": 0, "not_get": 0})
    for r in recs.get("iis_log_file", []):
        d = r["data"]
        files.append({k: d.get(k) for k in ("path", "site_id", "size", "created", "modified", "deleted", "found_by", "in_config_folder", "read",
                                             "not_read_because", "entries", "in_window", "kept", "first_entry", "last_entry")} | rec(r))
        site = f"W3SVC{d['site_id']}" if d.get("site_id") else (d.get("path") or "").rsplit("\\", 2)[-2] if "\\" in (d.get("path") or "") else "-"
        for day, v in (d.get("days") or {}).items():
            x = days[(site, day)]
            x["requests"] += v.get("requests", 0)
            x["kept"] += v.get("kept", 0)
            x["4xx"] += (v.get("status") or {}).get("4xx", 0)
            x["5xx"] += (v.get("status") or {}).get("5xx", 0)
            x["not_get"] += sum(n for m, n in (v.get("methods") or {}).items() if m not in ("GET", "HEAD", "-"))
    pivot = set(data.get("pivot_ips") or [])
    requests = []
    for r in data["requests"]:
        d = r["data"]
        requests.append({**rec(r), "time": r["time"], "type": "HTTP.sys error" if r["type"] == "httperr_entry" else "request",
                         "site": f"W3SVC{d['site_id']}" if d.get("site_id") else None, "client": d.get("c-ip"),
                         "method": d.get("cs-method"), "uri": d.get("cs-uri-stem") or d.get("cs-uri"), "query": None if d.get("cs-uri-query") in (None, "-") else d.get("cs-uri-query"),
                         "status": d.get("sc-status"), "user": None if d.get("cs-username") in (None, "-") else d.get("cs-username"),
                         "agent": None if d.get("cs(User-Agent)") in (None, "-") else d["cs(User-Agent)"].replace("+", " "),
                         "reason": d.get("s-reason"), "file": d.get("mapped_path"), "log": d.get("log_file"), "line": d.get("line"),
                         "for_file": r.get("for_file"), "by": r.get("by"), "pivot": d.get("c-ip") in pivot and not r.get("for_file")})
    requests.sort(key=lambda x: (not x["for_file"], not x["pivot"], -(_dt(x["time"]) or _EPOCH).timestamp()))
    return {"run": runs, "folders": folders, "files": files,
            "days": [{"site": s, "day": d, **v} for (s, d), v in sorted(days.items())],
            "requests": requests, "requests_total": data["requests_total"], "pivot_ips": sorted(pivot)}


def users_section(recs: dict, event_names: dict[str, str]) -> dict:
    resolve, machine = _resolver(recs, event_names)
    accounts = []
    for r in recs.get("sam:user_account", []):
        d = r["data"]
        flags = d.get("account_control_flags") or []
        accounts.append({**rec(r), 
            "username": d.get("username"), "rid": d.get("rid"), "sid": d.get("sid"), "full_name": d.get("full_name"),
            "comment": d.get("comment") or d.get("user_comment"), "enabled": "disabled" not in flags,
            "flags": [f for f in flags if f not in ("normal_account", "disabled")],
            "groups": d.get("groups") or [], "created": d.get("account_created"), "last_logon": d.get("last_logon"),
            "password_last_set": d.get("password_last_set"), "last_failed_logon": d.get("last_incorrect_password"),
            "logons": d.get("number_of_logons"), "failed_count": d.get("invalid_password_count"),
            "password_hint": d.get("password_hint"), "key_time": d.get("key_last_write_time"),
        })
    accounts.sort(key=lambda a: a["rid"] or 0)
    profiles = []
    for r in recs.get("security:user_profile", []):
        d = r["data"]
        sid = d.get("sid") or ""
        m = DOMAIN_SID.match(sid)
        kind = "local" if m and m.group(1) == machine else "domain" if m else "service / built-in"
        profiles.append({**rec(r), "sid": sid, "name": resolve(sid)["name"], "type": kind, "path": d.get("profile_image_path"),
                         "key_time": d.get("key_last_write_time")})
    groups = []
    for r in recs.get("sam:alias", []):
        d = r["data"]
        groups.append({**rec(r), "name": d.get("name"), "domain": d.get("domain"), "rid": d.get("rid"), "comment": d.get("comment"),
                       "members": [resolve(s) for s in d.get("member_sids") or []],
                       "key_time": d.get("key_last_write_time")})
    groups.sort(key=lambda g: (-len(g["members"]), g["name"] or ""))
    return {"accounts": accounts, "profiles": profiles, "groups": groups, "machine_sid": machine}


def _address(v) -> Optional[str]:
    if v in (None, "", "-", "::1", "127.0.0.1"):
        return v or None
    m = re.match(r"^\[?([^\]]+?)\]?:\d+$", str(v)) if str(v).count(":") == 1 or str(v).startswith("[") else None
    return m.group(1) if m else str(v)


def rdp_section(recs: dict, resolve) -> dict:
    events = []
    for e in recs.get("_events", []):
        if e["section"] != "rdp":
            continue
        f, eid, ch = e["fields"], e["event_id"], e["channel"]
        row = {**rec(e), "time": e["time"], "event": e["name"], "event_id": eid, "channel": ch, "direction": "inbound",
               "user": None, "address": None, "session": None, "logon_id": None, "client": None, "detail": None}
        if ch == LSM:
            row.update(user=f.get("User"), address=f.get("Address"), session=f.get("SessionID"))
        elif ch == RCM:
            dom = f.get("Param2")
            row.update(user=(f"{dom}\\{f.get('Param1')}" if dom else f.get("Param1")) or None, address=f.get("Param3"))
        elif ch == RDPCORE:
            row.update(address=_address(f.get("ClientIP")), detail=f.get("ConnType"))
        elif ch == RDPCLIENT:
            sid = e.get("user_sid")
            row.update(direction="outbound", address=f.get("Value"),
                       user=(resolve(sid)["name"] or sid) if sid else None)
        elif eid in (4624, 4625):
            row.update(user=f"{f.get('TargetDomainName')}\\{f.get('TargetUserName')}", address=_address(f.get("IpAddress")),
                       logon_id=f.get("TargetLogonId"), client=f.get("WorkstationName"),
                       detail=" ".join(str(x) for x in (f.get("Status"), f.get("SubStatus")) if x) or None)
        elif eid in (4778, 4779):
            row.update(user=f"{f.get('AccountDomain')}\\{f.get('AccountName')}", address=f.get("ClientAddress"),
                       logon_id=f.get("LogonID"), client=f.get("ClientName"), detail=f.get("SessionName"))
        row["local"] = row["address"] in (None, "LOCAL", "-", "::1", "127.0.0.1") and row["direction"] == "inbound"
        events.append(row)
    events.sort(key=lambda x: (x["time"] or "", _tie(x)))

    peers: dict[tuple, dict] = {}
    for r in events:
        if r["local"] or not r["address"]:
            continue
        p = peers.setdefault((r["direction"], r["address"].lower()), {
            "direction": r["direction"], "address": r["address"], "events": 0, "users": [], "first": r["time"], "last": r["time"]})
        p["events"] += 1
        p["last"] = r["time"]
        if r["user"] and r["user"] not in p["users"]:
            p["users"].append(r["user"])
    client = [{"server": r["data"].get("server"), "entry": r["data"].get("entry_name"), "username_hint": None,
               "user": r.get("user"), "source": "Default (MRU)", "key_time": r["data"].get("key_last_write_time")}
              for r in recs.get("network:rdp_client_mru", [])]
    client += [{"server": r["data"].get("hostname"), "entry": None, "username_hint": r["data"].get("UsernameHint"),
                "user": r.get("user"), "source": "Servers", "key_time": r["data"].get("key_last_write_time")}
               for r in recs.get("network:rdp_client_server", [])]
    return {"events": events, "peers": sorted(peers.values(), key=lambda p: (p["direction"], -p["events"])),
            "client_history": client}


def _inf_text(v: Any) -> Optional[str]:
    """`@usbport.inf,%usb.roothub.devicedesc%;USB Root Hub` -> `USB Root Hub`."""
    if not isinstance(v, str):
        return v
    return v.split(";", 1)[1].strip() if v.startswith("@") and ";" in v else v.strip()


_DEVICE_PATH = re.compile(r"(?i)(USBSTOR|SCSI|IDE|STORAGE|WPDBUSENUM|SWD)#([^#]+)#([^#]+)")


def _device_path_parts(path: Optional[str]) -> dict:
    """Bus, vendor, product, revision and serial from a MountedDevices device
    path (`_??_USBSTOR#Disk&Ven_X&Prod_Y&Rev_Z#<serial>&0#{class}`)."""
    m = _DEVICE_PATH.search(path or "")
    if not m:
        return {}
    fields = dict(re.findall(r"(Ven|Prod|Rev)_([^&]*)", m.group(2)))
    serial = m.group(3)
    serial = re.sub(r"&\d$", "", serial) if m.group(1).upper() == "USBSTOR" else serial
    return {"bus": m.group(1).upper(), "type": m.group(2).split("&", 1)[0], "vendor": fields.get("Ven", "").strip("_") or None,
            "product": (fields.get("Prod", "").strip("_").replace("_", " ")) or None, "revision": fields.get("Rev") or None,
            "serial": serial}


_STORAGE_SERVICES = {"usbstor", "uaspstor", "wudfwpdfs", "disk", "cdrom", "sbp2port"}
_NO_CONTAINER = "{00000000-0000-0000-ffff-ffffffffffff}"


def usb_section(recs: dict) -> dict:
    """Physical devices: Enum nodes (USB, USBSTOR, WPD, IDE) grouped by
    ContainerID, the id Windows gives every node of one physical device, so a
    UAS disk's USB node (VID/PID, serial) and its disk/WPD node (name, drive
    letter) are one row. MountedDevices listed on its own: it keeps volumes
    whose Enum keys are gone."""
    nodes = []
    for at in ("usb:usb_device", "usb:usbstor_device", "usb:portable_device", "usb:ide_storage_device"):
        for r in recs.get(at, []):
            nodes.append((at, r["data"]))
    groups: dict[str, list] = defaultdict(list)
    for i, (at, d) in enumerate(nodes):
        cid = (d.get("container_id") or "").lower()
        groups[cid if cid and cid != _NO_CONTAINER else f"node-{i}"].append((at, d))
    mounted = recs.get("usb:mounted_device", [])
    letters_by_raw: dict[str, list[str]] = defaultdict(list)
    for r in mounted:
        name = r["data"].get("mount_name") or ""
        if name.upper().startswith("\\DOSDEVICES\\") and r["data"].get("raw_hex"):
            letters_by_raw[r["data"]["raw_hex"]].append(name.split("\\")[-1])
    devices = []
    for key, members in groups.items():
        kinds = {at.split(":", 1)[1] for at, _ in members}
        names = [_inf_text(d.get("device_desc")) for at, d in members if at != "usb:usb_device"] + \
                [_inf_text(d.get("friendly_name")) for at, d in members if at == "usb:usb_device"]
        generic = re.compile(r"(?i)^(usb (input|composite|mass storage|attached scsi).*|.*root hub.*|[a-z]:\\?)$")
        name = next((n for n in names if n and not generic.match(n)), None) or next((n for n in names if n), None)
        usb = next((d for at, d in members if at == "usb:usb_device" and "&MI_" not in (d.get("vid_pid") or "")), None) or \
            next((d for at, d in members if at == "usb:usb_device"), None)
        letters = sorted({(d.get("friendly_name") or "").rstrip("\\") for at, d in members
                          if at == "usb:portable_device" and re.match(r"^[A-Za-z]:\\?$", d.get("friendly_name") or "")})
        for at, d in members:
            inst = (d.get("instance_id") or "").lower()
            for r in mounted:
                if inst and inst.replace("\\", "#") in (r["data"].get("device_path") or "").lower():
                    letters += letters_by_raw.get(r["data"].get("raw_hex"), [])
        services = {(d.get("service") or "").lower() for _, d in members}
        times = lambda f: [d.get(f) for _, d in members if d.get(f)]
        devices.append({
            "name": name, "vid_pid": (usb or {}).get("vid_pid"),
            "device_class": next((d.get("device_class") for _, d in members if d.get("device_class")), None),
            "serial": None if (usb or {}).get("synthesized_serial") else (usb or {}).get("instance_id"),
            "nodes": sorted(kinds), "letters": sorted(set(letters)), "container_id": None if key.startswith("node-") else key,
            "first_install": min(times("first_install_date") or times("install_date") or [None]),
            "last_arrival": max(times("last_arrival_date") or [None]), "last_removal": max(times("last_removal_date") or [None]),
            "storage": bool(kinds & {"usbstor_device", "portable_device"}) or bool(services & _STORAGE_SERVICES),
            "hub": all(re.search(r"(?i)root_hub|hub", (d.get("vid_pid") or "") + (d.get("service") or "")) for _, d in members),
            "ide": kinds == {"ide_storage_device"},
        })
    devices.sort(key=lambda x: x["last_arrival"] or x["first_install"] or "", reverse=True)
    mounts = []
    for r in mounted:
        d = r["data"]
        parts = _device_path_parts(d.get("device_path"))
        name = d.get("mount_name") or ""
        mounts.append({**rec(r), 
            "mount": name.replace("\\DosDevices\\", "").replace("\\??\\", ""), "letter": name.upper().startswith("\\DOSDEVICES\\"),
            "bus": parts.get("bus") or ("GPT partition" if d.get("gpt_partition_guid") else "MBR disk" if d.get("disk_signature") else None),
            "vendor": parts.get("vendor"), "product": parts.get("product"), "serial": parts.get("serial"),
            "disk_signature": d.get("disk_signature"), "letters": letters_by_raw.get(d.get("raw_hex"), []) if not name.upper().startswith("\\DOSDEVICES\\") else [],
            "volume_created": d.get("volume_guid_time"), "volume_node": d.get("volume_guid_node"),
            "key_time": d.get("key_last_write_time"), "removable": parts.get("bus") == "USBSTOR",
        })
    mounts.sort(key=lambda x: (not x["removable"], x["mount"]))
    bluetooth = [{"name": r["data"].get("name"), "mac": r["data"].get("mac_address"), "last_seen": r["data"].get("last_seen"),
                  "last_connected": r["data"].get("last_connected"), "key_time": r["data"].get("key_last_write_time")}
                 for r in recs.get("usb:bluetooth_paired_device", [])]
    return {"devices": devices, "mounts": mounts, "bluetooth": bluetooth}


# Microsoft, "4624(S): An account was successfully logged on" -- Logon types.
LOGON_TYPES = {"0": "System", "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
               "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive",
               "12": "CachedRemoteInteractive", "13": "CachedUnlock"}
# Microsoft, "4625(F): An account failed to log on" -- Status/SubStatus codes.
LOGON_FAILURES = {"0xc0000064": "user name does not exist", "0xc000006a": "wrong password", "0xc000006d": "bad user name or password",
                  "0xc000006e": "account restriction", "0xc000006f": "outside allowed logon hours", "0xc0000070": "workstation restriction",
                  "0xc0000071": "password expired", "0xc0000072": "account disabled", "0xc0000133": "clock out of sync with DC",
                  "0xc000015b": "logon type not granted", "0xc0000192": "NetLogon service not started", "0xc0000193": "account expired",
                  "0xc0000224": "must change password", "0xc0000234": "account locked out", "0xc0000413": "authentication firewall"}


def logons_section(recs: dict, resolve) -> dict:
    out = {"logons": [], "failures": [], "explicit": [], "account_events": []}
    for g in recs.get("_logons", []):
        g["type_name"] = LOGON_TYPES.get(str(g["logon_type"]), g["logon_type"])
        g["system"] = _is_system_account(g["user"], g["domain"])
        g["remote"] = g["ip"] not in (None, "", "-", "::1", "127.0.0.1") and not str(g["ip"]).startswith("fe80")
        out["logons"].append(g)
    for g in recs.get("_logon_failures", []):
        g["type_name"] = LOGON_TYPES.get(str(g["logon_type"]), g["logon_type"])
        g["reason"] = LOGON_FAILURES.get((g["sub_status"] or "").lower()) or LOGON_FAILURES.get((g["status"] or "").lower())
        out["failures"].append(g)
    for g in recs.get("_explicit_logons", []):
        g["system"] = _is_system_account(g["subject"].split("\\")[-1] if g["subject"] else None, None) and \
            _is_system_account(g["target"].split("\\")[-1] if g["target"] else None, None)
        out["explicit"].append(g)
    for e in recs.get("_account_events", []):
        f = e["fields"]
        target = f.get("TargetUserName")
        if e["event_id"] == 4781:
            target = f"{f.get('OldTargetUserName')} -> {f.get('NewTargetUserName')}"
        member = f.get("MemberName") if f.get("MemberName") not in (None, "-") else None
        member_sid = f.get("MemberSid")
        out["account_events"].append({
            "time": e["time"], "event_id": e["event_id"], "event": ACCOUNT_EVENTS.get(e["event_id"]),
            "target": "\\".join(x for x in (f.get("TargetDomainName"), target) if x),
            "member": member or ((resolve(member_sid)["name"] or member_sid) if member_sid else None),
            "by": "\\".join(x for x in (f.get("SubjectDomainName"), f.get("SubjectUserName")) if x),
        })
    for k in ("logons", "failures", "explicit"):
        out[k].sort(key=lambda g: (g["last"] or "", _tie(g)), reverse=True)
    out["account_events"].sort(key=lambda e: (e["time"] or "", _tie(e)), reverse=True)
    return out


SESSION_EVENT_LIMIT = 2000
# Handle requests/closes and Credential Manager reads: dropped first when a session is over the limit.
SESSION_NOISE = {("Security", 4656), ("Security", 4658), ("Security", 4690), ("Security", 5379)}
_SESSION_KIND = {
    ("Sysmon", 1): "process", ("Sysmon", 5): "process", ("Security", 4688): "process", ("Security", 4689): "process",
    ("Sysmon", 3): "network", ("Sysmon", 22): "network", ("Security", 5140): "network", ("Security", 5145): "network",
    ("Sysmon", 2): "file", ("Sysmon", 11): "file", ("Sysmon", 15): "file", ("Sysmon", 23): "file", ("Sysmon", 26): "file",
    ("Security", 4656): "file", ("Security", 4658): "file", ("Security", 4660): "file", ("Security", 4663): "file",
    ("Sysmon", 12): "registry", ("Sysmon", 13): "registry", ("Sysmon", 14): "registry",
    ("Security", 4624): "logon", ("Security", 4634): "logon", ("Security", 4647): "logon", ("Security", 4648): "logon",
    ("Security", 4672): "logon",
}


def _session_event(e: dict, index: dict) -> dict:
    """One linked event as a timeline row: what ran, and what it did."""
    f, eid = e["fields"], e["event_id"]
    src = "Sysmon" if e["channel"] == SYSMON_CHANNEL else "Security"
    g = lambda *ks: next((f[k] for k in ks if f.get(k) not in (None, "", "-")), None)  # noqa: E731
    process, detail, parent = g("Image", "NewProcessName", "ProcessName", "SourceImage"), None, None
    if (src, eid) in (("Sysmon", 1), ("Security", 4688)):
        detail, parent = g("CommandLine"), g("ParentImage", "ParentProcessName")
    elif (src, eid) == ("Sysmon", 3):
        dest = g("DestinationHostname")
        detail = f"{g('Protocol') or ''} {g('DestinationIp')}:{g('DestinationPort')}" + (f" ({dest})" if dest else "")
    elif (src, eid) == ("Sysmon", 22):
        detail = " -> ".join(x for x in (g("QueryName"), g("QueryResults")) if x)
    elif (src, eid) == ("Sysmon", 2):
        detail = f"{g('TargetFilename')}: creation time {g('PreviousCreationUtcTime')} -> {g('CreationUtcTime')}"
    elif src == "Sysmon" and eid in (11, 15, 23, 26):
        detail = g("TargetFilename")
    elif src == "Sysmon" and eid in (12, 13, 14):
        detail = " = ".join(x for x in (g("TargetObject"), g("Details")) if x)
    elif src == "Sysmon" and eid in (8, 10):
        detail = f"-> {g('TargetImage')}"
    elif src == "Sysmon" and eid == 7:
        detail = g("ImageLoaded")
    elif (src, eid) in (("Security", 5140), ("Security", 5145)):
        detail = " ".join(x for x in (g("ShareName"), g("RelativeTargetName"), f"from {g('IpAddress')}" if g("IpAddress") else None) if x)
    elif src == "Security" and eid in (4656, 4658, 4660, 4663):
        detail = " ".join(x for x in (g("ObjectType"), g("ObjectName")) if x)
    elif (src, eid) == ("Security", 4648):
        detail = f"as {g('TargetDomainName') or ''}\\{g('TargetUserName') or ''}" + (f" on {g('TargetServerName')}" if g("TargetServerName") else "")
    elif (src, eid) == ("Security", 4672):
        detail = " ".join((g("PrivilegeList") or "").split())
    elif src == "Security" and eid in (4698, 4699, 4700, 4701, 4702):
        detail = g("TaskName")
    if detail is None and src == "Security":
        detail = ", ".join(f"{k}: {v}" for k, v in f.items()
                           if not k.startswith("Subject") and v not in (None, "", "-") and not isinstance(v, (dict, list)))[:300] or None
    ref = _match_event(index, e["channel"], e["provider"], eid)
    name = (ref["references"][0].get("name") or ref["references"][0].get("description")) if ref else None
    return {"time": e["time"], "source": f"{src} {eid}", "event": name, "kind": _SESSION_KIND.get((src, eid), "other"),
            "process": process, "detail": detail, "parent": parent, "how": e["how"]}


def _session_noise(source: str) -> bool:
    """An event row's source is "<channel> <event ID>"; a browser visit's is the browser's name."""
    channel, _, eid = source.rpartition(" ")
    return eid.isdigit() and (channel, int(eid)) in SESSION_NOISE


def sessions_section(recs: dict, resolve) -> dict:
    """Logon sessions with everything the event logs tie to them: by logon ID (Security, Sysmon 1),
    by the ProcessGuid of a process started in the session (other Sysmon events), and browser visits by
    the same user while the session was open."""
    raw = recs.get("_sessions") or {"logons": [], "events": []}
    logons = raw["logons"]
    # Two logons for one sign-in (the elevated and filtered tokens of an administrator): Windows 10/2016 and
    # later link them in TargetLinkedLogonId; older ones log both at the same second with the same details.
    parent = {lg["key"]: lg["key"] for lg in logons}
    def find(k):
        while parent[k] != k:
            k = parent[k]
        return k
    by_id = defaultdict(list)
    for lg in logons:
        by_id[lg["logon_id"]].append(lg)
    groups = defaultdict(list)
    for lg in logons:
        start = _dt(lg["start"])
        if lg["linked_id"] not in (None, "", "0x0"):
            for other in by_id.get(lg["linked_id"], []):
                if start and _dt(other["start"]) and abs((_dt(other["start"]) - start).total_seconds()) <= 5:
                    parent[find(other["key"])] = find(lg["key"])
        elif lg["logon_type"] in ("2", "10", "11", "12"):
            groups[(lg["sid"], lg["logon_type"], lg["ip"], (lg["start"] or "")[:19])].append(lg["key"])
    for keys in groups.values():
        for k in keys[1:]:
            parent[find(k)] = find(keys[0])
    index, _ = _event_reference()
    events = defaultdict(list)
    for e in raw["events"]:
        if e["key"] in parent:  # not a system account's logon
            events[find(e["key"])].append(_session_event(e, index))
    merged = defaultdict(list)
    for lg in logons:
        merged[find(lg["key"])].append(lg)
    visits = recs.get("_visits", [])
    sessions, timelines = [], {}
    for key, parts in merged.items():
        parts.sort(key=lambda lg: (_dt(lg["start"]) or _EPOCH, _hex(lg["logon_id"]), _tie(lg)))  # a linked pair: lower ID first
        first = parts[0]
        ends = [lg["end"] for lg in parts if lg["end"]]
        end = max(ends, key=lambda v: _dt(v) or _EPOCH) if ends else None
        # The half of a pair without its own logoff ends with the other half's.
        rows = sorted((r for r in events.get(key, []) if not end or r["how"] != "logon ID" or (_dt(r["time"]) or _EPOCH) <= _dt(end)),
                      key=lambda r: (_dt(r["time"]) or _EPOCH, _tie(r)))
        until = end or (rows[-1]["time"] if rows else None)
        name = (first["user"] or "").lower()
        for v in visits:
            when = _dt(v.get("time"))
            if name and (v.get("user") or "").lower() == name and when and _dt(first["start"]) and _dt(until) \
                    and _dt(first["start"]) <= when <= _dt(until):
                rows.append({**rec(v), "time": v["time"], "source": v.get("browser") or "Browser", "event": "Page visited",
                             "kind": "browser", "process": None, "detail": v.get("url"), "parent": None, "how": "user + time"})
        rows.sort(key=lambda r: (_dt(r["time"]) or _EPOCH, _tie(r)))
        total = len(rows)
        if total > SESSION_EVENT_LIMIT:
            quiet = [r for r in rows if not _session_noise(r["source"])]
            rows = quiet[:SESSION_EVENT_LIMIT]
        start, stop = _dt(first["start"]), _dt(end)
        sid = first["sid"]
        sessions.append({
            "key": key, "user": "\\".join(x for x in (first["domain"], first["user"]) if x),
            "account": resolve(sid)["name"] if sid else None, "sid": sid,
            "logon_type": first["logon_type"], "type_name": LOGON_TYPES.get(str(first["logon_type"]), first["logon_type"]),
            "ip": first["ip"] if first["ip"] not in (None, "", "-") else None,
            "workstation": first["workstation"] if first["workstation"] not in (None, "", "-") else None,
            "process": first["process"], "package": first["package"],
            "logon_ids": [lg["logon_id"] for lg in parts], "start": first["start"], "end": end,
            "seconds": int((stop - start).total_seconds()) if start and stop else None,
            "admin": any(r["source"] == "Security 4672" for r in rows) or any(lg["elevated"] for lg in parts),
            "processes": sum(1 for r in rows if r["source"] in ("Sysmon 1", "Security 4688")),
            "events": total, "shown": len(rows),
        })
        timelines[key] = rows
    sessions.sort(key=lambda s: (_dt(s["start"]) or _EPOCH, _tie(s)), reverse=True)
    return {"sessions": sessions, "events": timelines, "error": raw.get("error")}


def ssh_section(recs: dict) -> dict:
    known = [{"user": r.get("user"), "host": r["data"].get("host_pattern") or r["data"].get("host_hash"),
              "hashed": bool(r["data"].get("host_hash")), "key_type": r["data"].get("key_type"), "marker": r["data"].get("marker")}
             for r in recs.get("ssh:known_host", [])]
    authorized = [{"user": r.get("user"), "key_type": r["data"].get("key_type"), "comment": r["data"].get("comment"),
                   "options": r["data"].get("options"), "key": r["data"].get("key_fingerprint_prefix")}
                  for r in recs.get("ssh:authorized_key", [])]
    config = [{"user": r.get("user"), "type": r["data"].get("block_type"), "pattern": r["data"].get("pattern"),
               "settings": [f"{k} {v}" for k, v in (r["data"].get("settings") or {}).items()]}
              for r in recs.get("ssh:config_block", [])]
    return {"known_hosts": known, "authorized_keys": authorized, "config": config}


_DEVICE_INSTANCE = re.compile(r"(?i)usbstor|usb\\vid|wpdbusenum|scsi\\disk|storage\\volume|swd\\wpd|bthenum")


def setupapi_section(recs: dict) -> list[dict]:
    """setupapi.dev.log sections. Its times are local; times converted with
    the host's time zone are used when the database has them."""
    rows = []
    for r in recs.get("setupapi:section", []):
        d = r["data"]
        start = _utc_time(r, "start_time")
        rows.append({**rec(r), "start": start, "start_local": None if start else d.get("start_time"), "title": d.get("section_title"),
                     "instance": d.get("instance_identifier"), "status": d.get("exit_status"), "errors": d.get("error_count"),
                     "device": bool(_DEVICE_INSTANCE.search(d.get("instance_identifier") or "")),
                     "install": "device install" in (d.get("section_title") or "").lower()})
    rows.sort(key=lambda x: x["start"] or x["start_local"] or "", reverse=True)
    return rows


EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"
EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"
_SAM_LINE = re.compile(r"^(.*):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::\s*$")
_HEXDUMP_LINE = re.compile(r"^ [0-9a-fA-F]{4}   ")


def find_secretsdump(db: Path, host: str) -> Optional[Path]:
    """theramin's `<host folder>/User_Account_Info/secrets_dump-Hashes-<host>.txt`,
    beside a host's own database or one folder down from a case database."""
    want = host.lower()
    for f in sorted(db.parent.glob("User_Account_Info/secrets_dump-Hashes-*.txt")) + \
            sorted(db.parent.glob("*/User_Account_Info/secrets_dump-Hashes-*.txt")):
        if f.stem[len("secrets_dump-Hashes-"):].lower() == want:
            return f
    return None


def parse_secretsdump(text: str) -> dict:
    """Impacket secretsdump.py LOCAL output. theramin appends (>>), so a
    re-run leaves several dumps in one file: the last one is read."""
    starts = [m.start() for m in re.finditer(r"(?m)^Impacket v", text)]
    if starts:
        text = text[starts[-1]:]
    out: dict = {"sam": [], "cached": [], "lsa": [], "errors": [], "bootkey_found": False}
    section, current = None, None
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.startswith("[-]"):
            out["errors"].append(line[3:].strip())
            continue
        if line.startswith("[*]"):
            head = line[3:].strip()
            if head.startswith("Target system bootKey"):
                out["bootkey_found"] = True
            elif head.startswith("Dumping local SAM hashes"):
                section = "sam"
            elif head.startswith("Dumping cached domain logon"):
                section = "cached"
            elif head.startswith("Dumping LSA Secrets"):
                section = "lsa"
            elif head.startswith("Cleaning up"):
                section = None
            elif section == "lsa":
                current = {"name": head, "values": []}
                out["lsa"].append(current)
            continue
        if not line.strip() or _HEXDUMP_LINE.match(line):
            continue
        if section == "sam":
            m = _SAM_LINE.match(line)
            if m:
                out["sam"].append({"user": m.group(1), "rid": int(m.group(2)), "lm": m.group(3).lower(), "nt": m.group(4).lower()})
        elif section == "cached":
            out["cached"].append({"value": line.strip()})
        elif section == "lsa" and current is not None:
            current["values"].append(line.strip())
    return out


def credentials_section(recs: dict, host: str, db: Path) -> dict:
    parsed = {}
    for r in recs.get("sam:user_account", []):
        d = r["data"]
        if d.get("rid") is not None:
            parsed[int(d["rid"])] = (d.get("nt_hash") or EMPTY_NT).lower()
    path = find_secretsdump(db, host)
    if path:
        try:
            dump = parse_secretsdump(path.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            dump = {"sam": [], "cached": [], "lsa": [], "errors": [f"{type(exc).__name__}: {exc}"]}
        for a in dump["sam"]:
            notes = []
            if a["nt"] == EMPTY_NT:
                notes.append("empty NT hash (no password stored)")
            if a["rid"] in parsed and parsed[a["rid"]] != a["nt"]:
                notes.append("differs from th_sam_parser.py")
            a.update(notes=notes, checked=a["rid"] in parsed)
        return {"source": str(path), **dump}
    # No secretsdump file (it didn't run, or found nothing): the parsers' own output.
    sam = []
    for r in sorted(recs.get("sam:user_account", []), key=lambda r: r["data"].get("rid") or 0):
        d = r["data"]
        nt = (d.get("nt_hash") or EMPTY_NT).lower()
        sam.append({**rec(r), "user": d.get("username"), "rid": d.get("rid"), "lm": (d.get("lm_hash") or EMPTY_LM).lower(), "nt": nt,
                    "notes": ["empty NT hash (no password stored)"] if nt == EMPTY_NT else [], "checked": False})
    cached = [{"value": r["data"].get("hashcat_format"), "domain": r["data"].get("domain"), "time": r.get("timestamp")}
              for r in recs.get("lsa_secrets:cached_domain_credential", [])]
    lsa = []
    for r in recs.get("lsa_secrets:secret", []):
        d = r["data"]
        lsa.append({**rec(r), "name": f"{d.get('secret_name')} ({d.get('value_slot')})",
                    "values": [f"{k}: {v}" for k, v in d.items() if k not in ("secret_name", "value_slot") and v not in (None, "")]})
    return {"source": None if not (sam or cached or lsa) else "th_sam_parser.py / lsa_secrets_parser.py",
            "sam": sam, "cached": cached, "lsa": lsa, "errors": []}


__all__ = [
    'EMPTY_LM',
    'EMPTY_NT',
    'LOGON_FAILURES',
    'LOGON_TYPES',
    'SESSION_EVENT_LIMIT',
    'SESSION_NOISE',
    '_DEVICE_INSTANCE',
    '_DEVICE_PATH',
    '_HEXDUMP_LINE',
    '_NO_CONTAINER',
    '_SAM_LINE',
    '_SESSION_KIND',
    '_STORAGE_SERVICES',
    '_address',
    '_device_path_parts',
    '_hex',
    '_inf_text',
    '_session_event',
    'credentials_section',
    'find_secretsdump',
    'logons_section',
    'parse_secretsdump',
    'rdp_section',
    'sessions_section',
    'setupapi_section',
    'ssh_section',
    'usb_section',
    'users_section',
    'web_logs_section',
]
