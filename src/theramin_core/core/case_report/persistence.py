"""Persistence: autostart, services, scheduled tasks, WMI, BITS jobs."""
from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any, Optional

from ._common import rec, _SERVICE_START, _alert_details, _tie, _utc_time


def _action(a: dict) -> Optional[str]:
    kind = a.get("action_type")
    if kind == "Exec":
        return " ".join(x for x in (a.get("command"), a.get("arguments")) if x) or None
    if kind == "ComHandler":
        return f"COM handler {a.get('class_id') or ''}".strip()
    if kind == "SendEmail":
        return f"Send email to {a.get('to') or '?'} via {a.get('server') or '?'}"
    if kind == "ShowMessage":
        return f"Show message: {a.get('title') or ''}".strip()
    return kind


def _trigger(t: dict) -> str:
    """"Logon CORP\\bob, from 2024-01-02T10:00:00": who or what, then the
    start boundary as written (a Time trigger fires at it)."""
    kind = (t.get("trigger_type") or "?").removesuffix("Trigger")
    parts = [kind]
    who = t.get("user_id") or t.get("state_change")
    if who:
        parts.append(" " + who)
    if kind == "Event" and t.get("subscription"):
        parts.append(" " + t["subscription"][:200])
    if t.get("start_boundary"):
        parts.append((", at " if kind == "Time" else ", from ") + t["start_boundary"])
    if t.get("enabled") is False:
        parts.append(" (disabled)")
    return "".join(parts)


def _xml_tag(text: str, tag: str) -> list[str]:
    return [html.unescape(m) for m in re.findall(rf"<{tag}>(.*?)</{tag}>", text or "", re.S)]


def tasks_section(recs: dict, resolve) -> dict:
    tasks: dict[str, dict] = {}

    def entry(path: Optional[str]) -> dict:
        return tasks.setdefault((path or "").lower(), {
            "path": path, "sources": [], "enabled": None, "hidden": None, "author": None, "description": None,
            "run_as": None, "run_level": None, "logon_type": None, "triggers": [], "actions": [],
            "registered": None, "registered_local": None, "last_registered": None, "last_run": None,
            "last_completed": None, "last_result": None, "key_time": None, "sd_present": None,
            "runs": None, "first_run_event": None, "last_run_event": None, "notes": []})

    for r in recs.get("scheduled_task:xml", []):
        d = r["data"]
        t = entry(d.get("task_path"))
        t["sources"].append("XML")
        t.update(rec(t, r))  # every record merged into the task
        principal = d.get("user_id") or d.get("group_id")
        if principal and principal.startswith("S-1-"):
            principal = resolve(principal)["name"] or principal
        registered = _utc_time(r, "created") or _utc_time(r, "date")
        t.update(enabled=d.get("enabled"), hidden=d.get("hidden"), author=d.get("author"),
                 description=d.get("description"), run_as=principal, run_level=d.get("run_level"),
                 logon_type=d.get("logon_type"), registered=registered,
                 registered_local=None if registered else (d.get("created") or d.get("date")),
                 triggers=[_trigger(x) for x in d.get("triggers") or [] if isinstance(x, dict)],
                 actions=[a for a in (_action(x) for x in d.get("actions") or [] if isinstance(x, dict)) if a])
    for r in recs.get("scheduled_task:registry_taskcache", []):
        d = r["data"]
        t = entry(d.get("task_path"))
        t["sources"].append("TaskCache")
        t.update(rec(t, r))  # every record merged into the task
        t.update(last_registered=d.get("last_registered_time"), last_run=d.get("launch_time"),
                 last_completed=d.get("unknown_time"), last_result=d.get("last_action_result"),
                 key_time=d.get("key_last_write_time"), sd_present=d.get("tree_sd_present"))
        t["author"] = t["author"] or d.get("author")
        t["description"] = t["description"] or d.get("description")
        if not t["actions"]:
            t["actions"] = [a for a in (_action(x) for x in d.get("actions") or [] if isinstance(x, dict)) if a]
    for r in recs.get("scheduled_task:taskcache_tree_only", []):
        d = r["data"]
        t = entry(d.get("task_path"))
        t["sources"].append("Tree only")
        t.update(rec(t, r))  # every record merged into the task
        t.update(key_time=t["key_time"] or d.get("key_last_write_time"), sd_present=d.get("tree_sd_present"))
    for run in recs.get("_task_runs", []):
        key = (run.get("task_path") or "").lower()
        if key in tasks:
            tasks[key].update(runs=run["count"], first_run_event=run["first"], last_run_event=run["last"])
    for t in tasks.values():
        src = set(t["sources"])
        if src == {"TaskCache"}:
            t["notes"].append("registered, XML file missing")
        elif src == {"XML"} and recs.get("scheduled_task:registry_taskcache"):
            t["notes"].append("XML file only, not in TaskCache")
        if t["sd_present"] is False:
            t["notes"].append("no SD value (hidden from schtasks)")
        t["microsoft"] = (t["path"] or "").lower().startswith("\\microsoft\\")

    events = []
    for e in recs.get("_events", []):
        if e["section"] != "tasks":
            continue
        f = e["fields"]
        user = f.get("UserContext") or f.get("UserName") or (
            f"{f.get('SubjectDomainName')}\\{f.get('SubjectUserName')}" if f.get("SubjectUserName") else None)
        content = f.get("TaskContent") or f.get("TaskContentNew") or ""
        commands = [" ".join(x for x in pair if x) for pair in zip(_xml_tag(content, "Command"),
                                                                     _xml_tag(content, "Arguments") + [""] * 50)]
        events.append({**rec(e), "time": e["time"], "event": e["name"], "event_id": e["event_id"], "channel": e["channel"],
                       "task": f.get("TaskName"), "user": user, "commands": commands,
                       "microsoft": (f.get("TaskName") or "").lower().startswith("\\microsoft\\")})
    events.sort(key=lambda x: (x["time"] or "", _tie(x)))
    rows = sorted(tasks.values(), key=lambda t: (t["path"] or "").lower())
    return {"tasks": rows, "events": events,
            "runs_counted": bool(recs.get("_task_runs"))}


def _joined(v: Any) -> Optional[str]:
    items = [str(x) for x in (v if isinstance(v, list) else [v]) if x not in (None, "", '""')]
    return ", ".join(items) or None


# autostart_parser.py record type -> (category, entry name, value); records of a
# type not listed here are shown with their key path and values.
_AUTOSTART = {
    "run_key": ("Run key", lambda d: d.get("value_name"), lambda d: d.get("command")),
    "startup_approved": ("StartupApproved", lambda d: f"{d.get('group')}: {d.get('value_name')}",
                         lambda d: "enabled" if d.get("enabled") else f"disabled {d.get('disabled_time') or ''}".strip()),
    "startup_folder_path": ("Startup folder location", lambda d: "Startup",
                            lambda d: d.get("user_shell_folders") or d.get("shell_folders")),
    "winlogon": ("Winlogon", lambda d: f"Winlogon ({d.get('view') or 'native'})",
                 lambda d: "; ".join(f"{k}={d[k]}" for k in ("shell", "userinit", "notify", "taskman", "system") if d.get(k))),
    "active_setup": ("Active Setup", lambda d: d.get("name") or d.get("component_id"), lambda d: d.get("stub_path")),
    "ifeo_debugger": ("IFEO debugger", lambda d: d.get("image_name"), lambda d: d.get("debugger")),
    "ifeo_setting": ("IFEO setting", lambda d: d.get("image_name"),
                     lambda d: "; ".join(f"{k}={d[k]}" for k in ("auto", "audit_level", "cwd_illegal_in_dll_search") if d.get(k) is not None)),
    "appinit_dlls": ("AppInit_DLLs", lambda d: f"AppInit_DLLs ({d.get('architecture')})",
                     lambda d: f"{d.get('appinit_dlls') or '(empty)'}; LoadAppInit_DLLs={d.get('load_appinit_dlls')}"),
    "boot_execute": ("BootExecute", lambda d: "BootExecute", lambda d: _joined(d.get("boot_execute"))),
    "lsa_security_packages": ("LSA packages", lambda d: "Security / Authentication / Notification",
                              lambda d: " | ".join(_joined(d.get(k)) or "-" for k in ("security_packages", "authentication_packages", "notification_packages"))),
    "lsa_security_providers": ("LSA security providers", lambda d: "SecurityProviders", lambda d: _joined(d.get("security_providers"))),
    "network_provider_order": ("Network providers", lambda d: "ProviderOrder", lambda d: _joined(d.get("provider_order"))),
    "print_monitor_dll": ("Print monitor", lambda d: d.get("monitor_name"), lambda d: d.get("driver")),
    "pending_file_rename": ("Pending file rename", lambda d: d.get("operation"),
                            lambda d: " -> ".join(x for x in (d.get("source_path"), d.get("destination_path")) if x)),
    "browser_helper_object": ("Browser helper object", lambda d: d.get("clsid"), lambda d: None),
    "shell_icon_overlay": ("Shell icon overlay", lambda d: (d.get("overlay_name") or "").strip(), lambda d: d.get("clsid")),
    "appkey": ("AppKey", lambda d: d.get("app_key"), lambda d: d.get("ShellExecute") or d.get("Association")),
    "display_calibrator": ("Display calibrator", lambda d: "DisplayCalibrator", lambda d: d.get("DisplayCalibrator")),
    "drivers32": ("Drivers32", lambda d: d.get("name"), lambda d: d.get("value")),
    "known_dll": ("KnownDLLs", lambda d: d.get("name"), lambda d: d.get("value")),
    "netsh_helper_dll": ("Netsh helper", lambda d: d.get("name"), lambda d: d.get("value")),
    "shell_extension_cached": ("Shell extension (cached)", lambda d: d.get("clsid"),
                               lambda d: " ".join(x for x in (d.get("interface_name"), d.get("first_load_time")) if x)),
}
# Shown elsewhere (RunMRU is user activity, terminal_services is the RDP page)
# or only a time of another record.
_AUTOSTART_SKIP = {"runmru", "terminal_services", "startup_approved_disabled"}
# Long system-wide lists, hidden by default on the page.
_AUTOSTART_COMMON = {"drivers32", "known_dll", "netsh_helper_dll", "shell_extension_cached"}


_HIVE_ROOT = {"software": "HKLM\\SOFTWARE", "system": "HKLM\\SYSTEM", "ntuser.dat": "HKCU", "usrclass.dat": "HKCU\\Software\\Classes"}


def autostart_section(recs: dict) -> list[dict]:
    rows = []
    for at, items in recs.items():
        if not at.startswith("autostart:"):
            continue
        kind = at.split(":", 1)[1]
        if kind in _AUTOSTART_SKIP:
            continue
        category, name, value = _AUTOSTART.get(kind, (kind.replace("_", " "), lambda d: d.get("key_path"),
                                                      lambda d: _alert_details(d.get("values"))))
        for r in items:
            d = r["data"]
            hive = _HIVE_ROOT.get(Path((r.get("source_path") or "").replace("\\", "/")).name.lower()) or d.get("hive")
            notes = []
            if kind == "run_key" and d.get("startup_approved_enabled") is False:
                notes.append(f"disabled in StartupApproved {d.get('startup_approved_disabled_time') or ''}".strip())
            if kind == "ifeo_debugger":
                notes.append("debugger runs instead of the program")
            if kind == "winlogon" and (d.get("shell") or "explorer.exe").strip().lower() != "explorer.exe":
                notes.append("Shell is not explorer.exe")
            if kind == "winlogon" and d.get("userinit") and not re.fullmatch(r"(?i)(c:\\windows\\system32\\)?userinit\.exe,?",
                                                                              d["userinit"].strip()):
                notes.append("Userinit has more than userinit.exe")
            if kind == "appinit_dlls" and d.get("appinit_dlls") and d.get("load_appinit_dlls"):
                notes.append("AppInit DLLs loaded")
            boot = [x for x in (d.get("boot_execute") or []) if isinstance(x, str) and x.strip()] if kind == "boot_execute" else []
            if any(not x.lower().startswith("autocheck autochk") for x in boot):
                notes.append("BootExecute has more than autochk")
            rows.append({**rec(r), 
                "category": category, "type": kind, "name": name(d), "value": value(d), "user": r.get("user"),
                "location": "\\".join(x for x in (hive, d.get("key_path")) if x) or None,
                "time": r.get("timestamp"), "time_desc": r.get("timestamp_desc"),
                "key_time": d.get("key_last_write_time"), "notes": notes, "common": kind in _AUTOSTART_COMMON,
            })
    for at in ("startup_lnk_file", "startup_file"):
        for r in recs.get(at, []):
            d = r["data"]
            payload = d.get("data") if isinstance(d.get("data"), dict) else {}
            link = d.get("link_info") if isinstance(d.get("link_info"), dict) else {}
            target = link.get("local_base_path") or payload.get("relative_path")
            value = " ".join(x for x in (target, payload.get("command_line_arguments")) if x) if at == "startup_lnk_file" else None
            macb = d.get("source_macb") if isinstance(d.get("source_macb"), dict) else {}
            rows.append({**rec(r), 
                "category": "Startup folder", "type": at, "user": r.get("user"),
                "name": d.get("file_name") or Path((r.get("source_path") or "").replace("\\", "/")).name,
                "value": value, "location": r.get("source_path"), "time": macb.get("created"),
                "time_desc": "Creation Time" if macb.get("created") else None, "key_time": None,
                "notes": [] if at == "startup_lnk_file" else ["not a shortcut: runs as is"], "common": False,
            })
    first = ["run_key", "startup_lnk_file", "startup_file", "winlogon", "ifeo_debugger", "startup_approved", "appinit_dlls",
             "boot_execute", "lsa_security_packages", "lsa_security_providers", "print_monitor_dll"]
    rows.sort(key=lambda x: (x["common"], first.index(x["type"]) if x["type"] in first else len(first), x["category"],
                             (x["name"] or "").lower()))
    return rows


def services_section(recs: dict) -> list[dict]:
    dlls = {(r["data"].get("control_set"), (r["data"].get("service_name") or "").lower()): r["data"]
            for r in recs.get("windows_service_dll", [])}
    rows = []
    for r in recs.get("windows_service", []):
        d = r["data"]
        dll = dlls.get((d.get("control_set"), (d.get("service_name") or "").lower()), {})
        image = d.get("image_path") or ""
        start = d.get("start_type") or _SERVICE_START.get(d.get("start_code"))
        rows.append({**rec(r), 
            "name": d.get("service_name"), "display": d.get("display_name"), "image_path": d.get("image_path"),
            "service_dll": dll.get("service_dll") or d.get("service_dll") or d.get("service_dll_on_service_key"),
            "start": start, "delayed": d.get("delayed_autostart"), "type": d.get("service_type"),
            "account": d.get("object_name"), "failure_command": d.get("failure_command"),
            "description": d.get("description"), "control_set": d.get("control_set"),
            "key_time": d.get("key_last_write_time"), "dll_key_time": dll.get("key_last_write_time"),
            "driver": "driver" in str(d.get("service_type") or "").lower() or str(image).lower().endswith(".sys"),
            "windows": bool(re.match(r"(?i)^\"?(?:\\systemroot\\|%systemroot%\\|%windir%\\|system32\\|[a-z]:\\windows\\)", image.strip())),
            "autostart": str(start or "").lower().startswith(("auto", "boot", "system")),
        })
    rows.sort(key=lambda x: x["key_time"] or "", reverse=True)
    return rows


def wmi_section(recs: dict) -> list[dict]:
    rows = []
    for r in recs.get("wmi:filter_to_consumer_binding", []):
        d = r["data"]
        c = d.get("consumer_details") if isinstance(d.get("consumer_details"), dict) else {}
        f = d.get("filter_details") if isinstance(d.get("filter_details"), dict) else {}
        rows.append({**rec(r), "kind": "binding", "consumer": d.get("consumer_name"), "filter": d.get("filter_name"),
                     "consumer_type": c.get("consumer_type"), "action": _alert_details({k: v for k, v in c.items() if k != "consumer_type"}),
                     "query": f.get("filter_query"), "known": d.get("is_known_common_binding"),
                     "unresolved": [x for x, v in (("consumer", c), ("filter", f)) if not v]})
    for r in recs.get("wmi:standalone_event_consumer", []):
        d = r["data"]
        c = d.get("consumer_details") if isinstance(d.get("consumer_details"), dict) else {}
        rows.append({**rec(r), "kind": "consumer, no binding", "consumer": d.get("consumer_name"), "filter": None,
                     "consumer_type": c.get("consumer_type"), "action": _alert_details({k: v for k, v in c.items() if k != "consumer_type"}),
                     "query": None, "known": None, "unresolved": []})
    for r in recs.get("wmi:standalone_event_filter", []):
        d = r["data"]
        f = d.get("filter_details") if isinstance(d.get("filter_details"), dict) else {}
        rows.append({**rec(r), "kind": "filter, no binding", "consumer": None, "filter": d.get("filter_name"), "consumer_type": None,
                     "action": None, "query": f.get("filter_query"), "known": None, "unresolved": []})
    return rows


# bits_parser.py's live qmgr.db records and normalize's from BitsParser.py's output.
BITS_TYPES = {"bits:job": "live", "bits:orphaned_file": "live", "bits:carved_job": "carved",
              "bits:carved_file": "carved", "bits:bitsparser_job": "BitsParser"}


def bits_section(recs: dict, resolve) -> list[dict]:
    """One row per BITS job or file entry no job references; identical rows
    (BitsParser carves the same job from several places) are one, counted."""
    rows: dict[str, dict] = {}
    for at, source in BITS_TYPES.items():
        for r in recs.get(at, []):
            d = r["data"]
            files = [f for f in d.get("files") or [] if isinstance(f, dict)]
            sid = d.get("owner_sid")
            row = {"source": source, "kind": "file entry" if at.endswith("file") else "job",
                   "name": d.get("name") or None, "description": d.get("description") or None,
                   "job_id": d.get("job_id"), "type": d.get("job_type"), "state": d.get("state"),
                   "owner": (resolve(sid)["name"] or sid) if sid else None, "sid": sid,
                   "command": " ".join(x for x in (d.get("command"), d.get("arguments")) if x) or None,
                   "urls": [f["source_url"] for f in files if f.get("source_url")],
                   "files": [f["dest_file"] for f in files if f.get("dest_file")],
                   "created": d.get("created") or next((f["created"] for f in files if f.get("created")), None),
                   "modified": d.get("modified")}
            key = json.dumps(row, sort_keys=True, default=str)
            if key in rows:
                rows[key]["copies"] += 1
            else:
                rows[key] = {**row, "copies": 1}
    return sorted(rows.values(), key=lambda x: x["modified"] or x["created"] or "", reverse=True)


__all__ = [
    'BITS_TYPES',
    '_AUTOSTART',
    '_AUTOSTART_COMMON',
    '_AUTOSTART_SKIP',
    '_HIVE_ROOT',
    '_action',
    '_joined',
    '_trigger',
    '_xml_tag',
    'autostart_section',
    'bits_section',
    'services_section',
    'tasks_section',
    'wmi_section',
]
