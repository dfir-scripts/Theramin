#!/usr/bin/env python3
r"""
normalize.py
=============
Post-processing normalizer (`run_tree()`, installed as th_normalize.py): streams a host folder's parser output
(<case>/<HOST>/<Category>/...) into <HOST>/Normalized/, one ECS (Elastic Common Schema) document per record, for
duckdb_ingest.py to read. The input is never changed; every original envelope field and the whole `data` object are
carried over under `theramin.*`. Each file is identified by content (classify_file): the parsers' JSONL, named by its
records' `source_tool`; evtx_dump's per-log JSONL (bare `{"Event": ...}` lines, identical to evtx_parser.py's
`data.event` -- checked on all 326,142 Security events of TESTRD-01), wrapped as evtx_parser.py wraps them; and
Hayabusa's JSONL, as ECS alert documents.

Each document:
  - `@timestamp`: the record's `timestamp` in UTC. `Z` values pass
    through; offsets are applied; zone-less values are local time and
    are converted with the image's own time zone (SYSTEM
    TimeZoneKeyName, from system_config output, mapped to IANA by
    reference/windows_zones.json). setupapi records, whose only times
    are local, are timed by their section start / boot session time.
    Only task XML dates are known to be local; any other zone-less
    `timestamp` is older parser output (python-registry's naive UTC
    `str(key.timestamp())`, amcache's `MM/DD/YYYY`) and is read as UTC.
    `theramin.timestamp_method` says which ("utc", "offset", "local",
    "local_unconverted" when the zone is unknown, "utc_assumed",
    "unparsed"), and the raw value is kept in `theramin.timestamp_raw`.
  - `theramin.times`: the same conversion for times inside `data` that
    are known to be local (NetworkList dates, task XML dates, setupapi
    times, Source OS "Updated on"). `data` itself is never rewritten.
  - typed ECS fields pulled from known `data` keys -- host, user, file,
    process, registry, url, group, source.ip, winlog/event.code -- so one
    query works across parsers ("every record about cmd.exe").
  - `theramin.data`: the record's `data`, indexed by Elastic as one
    `flattened` field (no field explosion, no type conflicts).

DST: a local time that falls in a fall-back hour is converted with the
earlier offset and marked `ambiguous`; one in a spring-forward gap is
marked `nonexistent`. Both keep the raw value.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import ipaddress
import json
import logging
import multiprocessing
import os
import re
import shutil
import sys
import threading
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator, Optional
from zoneinfo import ZoneInfo

from theramin_core.core import resources, zjsonl

log = logging.getLogger("normalize")

ECS_VERSION = "8.11.0"
# The repo's reference/ copy, or where install-forensic-tools.sh puts it
# beside the installed th_normalize.py; THERAMIN_ZONES overrides.
_ZONES_CANDIDATES = [
    Path(__file__).parent / "reference" / "windows_zones.json",
    Path(sys.prefix) / "share" / "theramin" / "windows_zones.json",
    Path(__file__).parent / "th_windows_zones.json",
]
ZONES_PATH = next((p for p in _ZONES_CANDIDATES if p.exists()), _ZONES_CANDIDATES[0])
# The dfir-scripts.github.io event reference (build_event_reference.py), found
# the same way; THERAMIN_EVENT_REFERENCE overrides. Without it events get no event_ref.
_EVENT_REF_CANDIDATES = [
    Path(__file__).parent / "reference" / "windows_event_reference.json",
    Path(sys.prefix) / "share" / "theramin" / "windows_event_reference.json",
    Path(__file__).parent / "th_windows_event_reference.json",
]
# The dfir-scripts.github.io registry artifact schema, found the same way;
# THERAMIN_REGISTRY_REFERENCE overrides. Without it registry records get no registry_ref.
_REGISTRY_REF_CANDIDATES = [
    Path(__file__).parent / "reference" / "windows_registry_artifacts_schema_v0.3.json",
    Path(sys.prefix) / "share" / "theramin" / "windows_registry_artifacts_schema_v0.3.json",
    Path(__file__).parent / "th_windows_registry_artifacts_schema_v0.3.json",
]
NORMALIZED_DIR = "Normalized"

_ISO_Z = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$")
# Hayabusa writes a space before the offset: `2020-02-18 05:16:59.126 +00:00`.
_ISO_OFFSET = re.compile(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?) ?([+-]\d\d:?\d\d)$")
_ISO_NAIVE = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d(?::\d\d(?:\.\d+)?)?)$")
_US_MDY = re.compile(r"^(\d\d?)/(\d\d?)/(\d{4}) (\d\d?):(\d\d):(\d\d)$")
_SID = re.compile(r"^S-1-\d+(-\d+)+$")

# (parser, artifact_type) -> data keys holding local times. Top-level
# naive timestamps (task XML RegistrationInfo/Date) are handled generally.
LOCAL_DATA_TIMES = {
    ("network", "network:profile"): ["DateCreated", "DateLastConnected"],
    ("setupapi_log", "setupapi:section"): ["start_time", "end_time"],
    ("setupapi_log", "setupapi:boot_session"): ["boot_time"],
    ("scheduled_tasks", "scheduled_task:xml"): ["created", "date", "triggers[].start_boundary", "triggers[].end_boundary"],
    ("system_config", "system_config:source_os"): ["updated_on"],
}
# Records whose zone-less `timestamp` is local time: task XML
# RegistrationInfo/Date (the schema's dateTime without a zone). Other
# zone-less timestamps are UTC.
LOCAL_TOP_LEVEL_PARSERS = {"scheduled_tasks"}
# setupapi: no envelope timestamp; time the record by its local start.
TIMESTAMP_FROM_LOCAL_DATA = {
    ("setupapi_log", "setupapi:section"): ("start_time", "Section Start Time"),
    ("setupapi_log", "setupapi:boot_session"): ("boot_time", "Boot Session Time"),
}

_REGISTRY_HIVES = {
    "system": ("HKLM", "SYSTEM"), "software": ("HKLM", "SOFTWARE"), "sam": ("HKLM", "SAM"),
    "security": ("HKLM", "SECURITY"), "ntuser.dat": ("HKU", None), "usrclass.dat": ("HKU", None),
}


# ---------------------------------------------------------------------------
# Time
# ---------------------------------------------------------------------------

def _load_zone_table(path: Optional[Path] = None) -> dict[str, str]:
    path = path or Path(os.environ.get("THERAMIN_ZONES") or ZONES_PATH)
    return json.loads(path.read_text())["zones"]


def time_zone_from_file(path: Path) -> tuple[Optional[str], Optional[str]]:
    """(Windows zone name, IANA name) from a system_config output file."""
    if not path.exists():
        return None, None
    with zjsonl.open_text(path) as f:
        for line in f:
            if '"system_config:timezone"' not in line:
                continue
            try:
                d = json.loads(line).get("data") or {}
            except json.JSONDecodeError:
                continue
            name = d.get("TimeZoneKeyName") or d.get("StandardName")
            if name:
                return name, _load_zone_table().get(name)
    return None, None


def _fmt(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    s = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if dt.microsecond:
        s += f".{dt.microsecond:06d}".rstrip("0")
    return s + "Z"


def _parse_naive(value: str) -> Optional[datetime]:
    m = _ISO_NAIVE.match(value)
    if m:
        t = m.group(2)
        if len(t) == 5:
            t += ":00"
        try:
            return datetime.fromisoformat(f"{m.group(1)}T{t}")
        except ValueError:
            return None
    m = _US_MDY.match(value)
    if m:
        mo, d, y, h, mi, s = (int(x) for x in m.groups())
        try:
            return datetime(y, mo, d, h, mi, s)
        except ValueError:
            return None
    return None


def convert_local(naive: datetime, zone: Optional[ZoneInfo]) -> tuple[Optional[str], str, list[str]]:
    """(utc string or None, method, flags) for a local wall-clock time."""
    if zone is None:
        return None, "local_unconverted", []
    flags = []
    first = naive.replace(tzinfo=zone, fold=0)
    second = naive.replace(tzinfo=zone, fold=1)
    if first.utcoffset() != second.utcoffset():
        # fold matters only in a gap or an overlap; a gap's wall time doesn't round-trip.
        back = first.astimezone(timezone.utc).astimezone(zone).replace(tzinfo=None)
        flags.append("ambiguous" if back == naive else "nonexistent")
    return _fmt(first), "local", flags


# A record's time outside [TIME_FLOOR, the host's ceiling] is no time Windows' clock gave it -- a zero written as 1970,
# a DOS zero date, a value decoded with the wrong rule, carved bytes -- or one so odd it would only lead the timeline
# (a key written in 2175). It loses @timestamp (undated: out of the timeline, still found by search) and keeps the
# value as theramin.timestamp_out_of_range, flagged "out_of_range". The ceiling: a day after the newest of the host's
# parser outputs, which were written after the disk was acquired (time_ceiling).
TIME_FLOOR = "1980-01-01T00:00:00"


def time_ceiling(paths) -> Optional[str]:
    """A day after the newest modification time of these files (ISO, UTC, seconds), or None when there are none."""
    newest = max((p.stat().st_mtime for p in paths if p.exists()), default=None)
    if newest is None:
        return None
    return (datetime.fromtimestamp(newest, timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")


def out_of_range(ts: Optional[str], ceiling: Optional[str]) -> bool:
    """ts (normalize_time's UTC form) before TIME_FLOOR or after ceiling."""
    return bool(ts) and (ts[:19] < TIME_FLOOR or (ceiling is not None and ts[:19] > ceiling))


def normalize_time(value, zone: Optional[ZoneInfo], assume_local: bool = True) -> tuple[Optional[str], Optional[str], list[str]]:
    """(utc, method, flags) for one time value of any shape seen in the
    parser output. `assume_local` says whether a zone-less value is local
    time (converted with `zone`) or UTC ("utc_assumed")."""
    if value is None or value == "":
        return None, None, []
    if not isinstance(value, str):
        return None, "unparsed", []
    m = _ISO_Z.match(value)
    if m:
        return value if not m.group(2) else _fmt(datetime.fromisoformat(value[:-1] + "+00:00")), "utc", []
    m = _ISO_OFFSET.match(value)
    if m:
        try:
            return _fmt(datetime.fromisoformat(m.group(1).replace(" ", "T") + m.group(2))), "offset", []
        except ValueError:
            return None, "unparsed", []
    naive = _parse_naive(value)
    if naive is None:
        return None, "unparsed", []
    if assume_local:
        return convert_local(naive, zone)
    return _fmt(naive.replace(tzinfo=timezone.utc)), "utc_assumed", []


def _get_path(data: dict, path: str) -> list:
    """Values at a dotted path; `name[]` descends into each list element."""
    vals = [data]
    for part in path.split("."):
        nxt = []
        is_list = part.endswith("[]")
        key = part[:-2] if is_list else part
        for v in vals:
            if not isinstance(v, dict) or key not in v:
                continue
            x = v[key]
            if is_list:
                nxt.extend(x if isinstance(x, list) else [])
            else:
                nxt.append(x)
        vals = nxt
    return vals


# ---------------------------------------------------------------------------
# ECS fields
# ---------------------------------------------------------------------------

def _set(doc: dict, path: str, value) -> None:
    if value is None or value == "" or value == []:
        return
    parts = path.split(".")
    d = doc
    for p in parts[:-1]:
        d = d.setdefault(p, {})
    d.setdefault(parts[-1], value)


def _win_basename(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]


def _file(doc: dict, path, prefix: str = "file") -> None:
    if not isinstance(path, str) or not path:
        return
    _set(doc, f"{prefix}.path", path)
    name = _win_basename(path)
    _set(doc, f"{prefix}.name", name)
    if "." in name.strip("."):
        _set(doc, f"{prefix}.extension", name.rsplit(".", 1)[-1].lower())
    if prefix == "file" and ("\\" in path or "/" in path):
        _set(doc, "file.directory", path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[0])


def _int(v) -> Optional[int]:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v if -2**63 <= v < 2**63 else None
    if isinstance(v, str):
        try:
            return int(v, 16) if v.lower().startswith("0x") else int(v)
        except ValueError:
            return None
    return None


def _ip(v) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _user(doc: dict, value) -> None:
    if not isinstance(value, str) or not value or value == "-":
        return
    if _SID.match(value):
        _set(doc, "user.id", value)
    else:
        _set(doc, "user.name", value)


def _registry(doc: dict, rec: dict, d: dict) -> None:
    key_path = d.get("key_path")
    if not isinstance(key_path, str) or not key_path:
        return
    hive_file = (rec.get("source_path") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    hive, root = _REGISTRY_HIVES.get(hive_file, (None, None))
    key = f"{root}\\{key_path}" if root else key_path
    _set(doc, "registry.key", key)
    if hive:
        _set(doc, "registry.hive", hive)
        _set(doc, "registry.path", f"{hive}\\{key}")
    if isinstance(d.get("value_name"), str):
        _set(doc, "registry.value", d["value_name"])


def _evtx(doc: dict, d: dict) -> None:
    event = (d.get("event") or {}).get("Event") or {}
    system = event.get("System") or {}
    ed = event.get("EventData") if isinstance(event.get("EventData"), dict) else {}
    eid = system.get("EventID")
    eid = eid.get("#text") if isinstance(eid, dict) else eid
    provider = ((system.get("Provider") or {}).get("#attributes") or {}).get("Name")
    channel = system.get("Channel")
    _set(doc, "winlog.channel", channel)
    _set(doc, "winlog.provider_name", provider)
    _set(doc, "winlog.computer_name", system.get("Computer"))
    _set(doc, "winlog.record_id", _int(system.get("EventRecordID") or d.get("event_record_id")))
    if eid is not None:
        _set(doc, "winlog.event_id", str(eid))
        _set(doc, "event.code", str(eid))
    _set(doc, "event.provider", provider)
    try:
        eid = int(eid)
    except (TypeError, ValueError):
        return
    if channel == "Security" and eid == 4688:
        _set(doc, "process.executable", ed.get("NewProcessName"))
        if isinstance(ed.get("NewProcessName"), str):
            _set(doc, "process.name", _win_basename(ed["NewProcessName"]))
        _set(doc, "process.command_line", ed.get("CommandLine"))
        _set(doc, "process.pid", _int(ed.get("NewProcessId")))
        _set(doc, "process.parent.executable", ed.get("ParentProcessName"))
        _set(doc, "process.parent.pid", _int(ed.get("ProcessId")))
    elif channel == "Microsoft-Windows-Sysmon/Operational" and isinstance(ed.get("Image"), str):
        _set(doc, "process.executable", ed.get("Image"))
        _set(doc, "process.name", _win_basename(ed["Image"]))
        _set(doc, "process.pid", _int(ed.get("ProcessId")))
        _set(doc, "process.command_line", ed.get("CommandLine"))
        _set(doc, "process.parent.executable", ed.get("ParentImage"))
        _set(doc, "process.parent.command_line", ed.get("ParentCommandLine"))
        _set(doc, "process.parent.pid", _int(ed.get("ParentProcessId")))
        if isinstance(ed.get("User"), str) and "\\" in ed["User"]:
            dom, name = ed["User"].split("\\", 1)
            _set(doc, "user.domain", dom)
            _set(doc, "user.name", name)
        for k in ("Hashes", "Hash"):
            if isinstance(ed.get(k), str):
                for part in ed[k].split(","):
                    if "=" in part:
                        algo, val = part.split("=", 1)
                        if algo.lower() in ("md5", "sha1", "sha256"):
                            _set(doc, f"process.hash.{algo.lower()}", val.lower())
        if eid == 3:
            _set(doc, "source.ip", _ip(ed.get("SourceIp")))
            _set(doc, "source.port", _int(ed.get("SourcePort")))
            _set(doc, "destination.ip", _ip(ed.get("DestinationIp")))
            _set(doc, "destination.port", _int(ed.get("DestinationPort")))
        if isinstance(ed.get("TargetFilename"), str):
            _file(doc, ed["TargetFilename"])
        if isinstance(ed.get("TargetObject"), str):
            _set(doc, "registry.path", ed["TargetObject"])
    if channel == "Security" and ed:
        for name_k, dom_k, sid_k in (("TargetUserName", "TargetDomainName", "TargetUserSid"),
                                     ("SubjectUserName", "SubjectDomainName", "SubjectUserSid")):
            if ed.get(name_k) not in (None, "", "-"):
                _set(doc, "user.name", ed.get(name_k))
                if ed.get(dom_k) not in (None, "", "-"):
                    _set(doc, "user.domain", ed.get(dom_k))
                if isinstance(ed.get(sid_k), str) and _SID.match(ed[sid_k]):
                    _set(doc, "user.id", ed[sid_k])
                break
        _set(doc, "source.ip", _ip(ed.get("IpAddress")))
        _set(doc, "source.port", _int(ed.get("IpPort")) or None)
        _set(doc, "winlog.logon.type", str(ed["LogonType"]) if ed.get("LogonType") is not None else None)


_CRITICALITY = {"Low": 1, "Medium": 2, "High": 3}
_event_ref_index: Optional[dict] = None
_event_ref_cache: dict = {}


def _load_event_reference() -> dict:
    """{(channel lower, event id): [(provider lower or None, brief)]}; the
    brief is what each document carries -- the descriptions stay in the file.
    The first reference names the event (the general page comes first: 4624 is
    "An account was successfully logged on", not the RDP page's "Type 10/7").
    The linked Sigma rules' techniques are not copied: they are what could
    match the event type, not what this event is."""
    global _event_ref_index
    if _event_ref_index is not None:
        return _event_ref_index
    _event_ref_index = {}
    env = os.environ.get("THERAMIN_EVENT_REFERENCE")
    path = Path(env) if env else next((p for p in _EVENT_REF_CANDIDATES if p.exists()), None)
    if path is None or not path.exists():
        log.warning("No windows_event_reference.json: event logs get no event_ref")
        return _event_ref_index
    for e in json.loads(path.read_text())["events"]:
        refs = e["references"]
        crit = max((r.get("criticality") for r in refs if r.get("criticality") in _CRITICALITY),
                   key=_CRITICALITY.get, default=None)
        brief = {
            "name": refs[0].get("name") or refs[0].get("description"),
            "category": next((r["category"] for r in refs if r.get("category")), None),
            "criticality": crit,
            "appendix_l": any(r.get("appendix_l") for r in refs),
            "pages": sorted({r["page"] for r in refs}),
        }
        _event_ref_index.setdefault((e["channel"].lower(), e["event_id"]), []).append(
            (e["provider"].lower() if e["provider"] else None, brief))
    return _event_ref_index


def event_reference(channel: Optional[str], provider: Optional[str], event_id) -> Optional[dict]:
    """The reference brief for one event: channel (case-insensitive) and ID,
    and the provider where the reference pins one (System/Application IDs
    are only unique per provider); as event_log_summary.py matches."""
    key = (channel, provider, event_id)
    if key in _event_ref_cache:
        return _event_ref_cache[key]
    try:
        eid = int(event_id)
    except (TypeError, ValueError):
        return None
    candidates = _load_event_reference().get(((channel or "").lower(), eid), [])
    prov = (provider or "").lower()
    found = next((b for p, b in candidates if p and p == prov), None) or next((b for p, b in candidates if p is None), None)
    _event_ref_cache[key] = found
    return found


# The schema's hive names are the hive files' names.
_SCHEMA_HIVES = {f.upper() for f in _REGISTRY_HIVES} | {"AMCACHE.HVE"}
# Named-family / named-tool entries: the indicator is a value under a generic
# key (Vawtrak lists HKLM\...\Run), so a key match would tag every value there.
_VALUE_LEVEL_CATEGORIES = {"malware_indicators", "lolrmm_abused_rmm_tools", "notable_attacker_tools",
                           "portable_tools_no_registry"}
# Filed under user_activity_and_mru on the site; drop once it moves to malware_indicators.
_VALUE_LEVEL_ENTRIES = {"Vawtrak Banking Trojan Indicators"}
_WILDCARD_SEGMENTS = {"*", "<subkey>"}
_CONTROL_SET = re.compile(r"^(controlset\d{3}|currentcontrolset)$")
_registry_ref_index: Optional[dict] = None
_registry_ref_cache: dict = {}


def _key_segments(key: str) -> tuple:
    """`/` is part of a key name, not a separator (Amcache's c:/windows/... subkeys)."""
    return tuple("controlset001" if _CONTROL_SET.match(s) else s
                 for s in key.strip("\\").lower().split("\\"))


def _load_registry_reference() -> dict:
    """{(hive, segment count): [(segments, key, name, category)]} from the
    schema's general entries; a key belongs to each hive its entry lists
    (SAM\\Domains\\... is the SAM hive's own root key, not a hive prefix)."""
    global _registry_ref_index
    if _registry_ref_index is not None:
        return _registry_ref_index
    _registry_ref_index = {}
    env = os.environ.get("THERAMIN_REGISTRY_REFERENCE")
    path = Path(env) if env else next((p for p in _REGISTRY_REF_CANDIDATES if p.exists()), None)
    if path is None or not path.exists():
        log.warning("No windows_registry_artifacts_schema_v0.3.json: registry records get no registry_ref")
        return _registry_ref_index
    for cat_id, cat in json.loads(path.read_text())["categories"].items():
        if cat_id in _VALUE_LEVEL_CATEGORIES:
            continue
        for a in cat["artifacts"]:
            if a["name"] in _VALUE_LEVEL_ENTRIES:
                continue
            hives = [h.upper() for h in a["hive"] if h.upper() in _SCHEMA_HIVES]
            for key in a["keys"]:
                segs = _key_segments(key)
                for hive in hives:
                    _registry_ref_index.setdefault((hive, len(segs)), []).append((segs, key, a["name"], cat["name"]))
    return _registry_ref_index


def registry_reference(source_path: Optional[str], key_path) -> Optional[dict]:
    """The schema entries describing exactly this key (not a parent of it) in
    the hive the record came from (its source file's name): names and
    categories, and the schema's own spelling of the key."""
    if not isinstance(key_path, str) or not key_path or not source_path:
        return None
    hive = source_path.replace("\\", "/").rsplit("/", 1)[-1].upper()
    if hive not in _SCHEMA_HIVES:
        return None
    segs = _key_segments(key_path)
    key = (hive, segs)
    if key in _registry_ref_cache:
        return _registry_ref_cache[key]
    found = [(k, name, cat) for pattern, k, name, cat in _load_registry_reference().get((hive, len(segs)), [])
             if all(p in _WILDCARD_SEGMENTS or p == s for p, s in zip(pattern, segs))]
    brief = None
    if found:
        brief = {"names": sorted({n for _, n, _ in found}), "categories": sorted({c for _, _, c in found}),
                 "key": found[0][0]}
    _registry_ref_cache[key] = brief
    return brief


def ecs_fields(parser: str, rec: dict) -> dict:
    """Typed ECS fields for one record, from its known data keys."""
    doc: dict = {}
    d = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    at = rec.get("artifact_type") or ""
    _user(doc, rec.get("user"))

    if parser == "evtx":
        _evtx(doc, d)
    elif parser == "mft":
        path = d.get("full_path")
        if d.get("volume") and isinstance(path, str):  # another volume's $MFT: say which drive
            path = d["volume"] + "\\" + path.replace("/", "\\")
        _file(doc, path)
        _set(doc, "file.size", _int(d.get("file_size")))
        _set(doc, "file.inode", str(d["entry_id"]) if d.get("entry_id") is not None else None)
        _set(doc, "file.type", "dir" if d.get("is_directory") else "file")
    elif parser == "usnjrnl":
        path = d.get("full_path")
        if d.get("volume") and isinstance(path, str):  # another volume's journal, as mft
            path = d["volume"] + "\\" + path.replace("/", "\\")
        _file(doc, path or d.get("filename"))
    elif parser == "amcache":
        if at == "amcache:file":
            _file(doc, d.get("full_path"))
            _set(doc, "file.size", _int(d.get("size")))
            _set(doc, "file.hash.sha1", d.get("sha1"))
        elif at.startswith("amcache:driver_binary"):
            _file(doc, (d.get("entry_key") or "").replace("/", "\\") or None)
            _set(doc, "file.hash.sha1", d.get("driver_id"))
        elif at == "amcache:application_shortcut":
            _file(doc, d.get("shortcut_path"))
            _set(doc, "file.target_path", d.get("shortcut_target_path"))
    elif parser == "mpdetection":
        # a file Defender detected: its path (a file inside another, a script's stream, is "<path>-><inner>")
        if d.get("resource_type") in ("file", "taskscheduler") and isinstance(d.get("resource"), str):
            _file(doc, d["resource"].split("->", 1)[0])
        _set(doc, "process.pid", d.get("pid"))
    elif parser == "prefetch":
        _set(doc, "process.name", d.get("executable_name"))
    elif parser == "bam":
        _set(doc, "process.executable", d.get("executable_path"))
        if isinstance(d.get("executable_path"), str):
            _set(doc, "process.name", _win_basename(d["executable_path"]))
        _user(doc, d.get("user_sid"))
    elif parser in ("shimcache", "recentfilecache"):
        _file(doc, d.get("path"))
    elif parser in ("lnk", "jumplist"):
        if at == "jumplist_entry":
            _file(doc, d.get("path"))
        _set(doc, "file.target_path", d.get("target_path") or (d.get("link_info") or {}).get("local_base_path"))
    elif parser in ("chrome", "browser", "webcache", "activitiescache"):
        _set(doc, "url.original", d.get("url"))
        _file(doc, d.get("target_path"))
    elif parser == "sam":
        _user(doc, d.get("username"))
        _user(doc, d.get("sid") or d.get("member_sid"))
        _set(doc, "group.name", d.get("alias_name") or (d.get("name") if at == "sam:alias" else None))
    elif parser == "user_activity" and at == "user_activity:userassist":
        _file(doc, d.get("name"))
    elif parser == "autostart" and at == "autostart:run_key":
        _set(doc, "registry.data.strings", [d["command"]] if isinstance(d.get("command"), str) else None)
    elif parser == "services" and d.get("control_set") and d.get("service_name"):
        sub = "\\Parameters" if at == "windows_service_dll" else ""
        key = f"SYSTEM\\{d['control_set']}\\Services\\{d['service_name']}{sub}"
        _set(doc, "registry.key", key)
        _set(doc, "registry.hive", "HKLM")
        _set(doc, "registry.path", f"HKLM\\{key}")
    elif parser == "recyclebin":
        _file(doc, d.get("original_path") or d.get("original_filename"))
        _set(doc, "file.size", _int(d.get("file_size") or d.get("original_size")))
    elif parser == "bits":
        files = [f for f in d.get("files") or [] if isinstance(f, dict)]
        first = files[0] if files else d
        _set(doc, "url.original", first.get("source_url"))
        _file(doc, first.get("dest_file"))

    elif parser == "memprocfs":
        _memory(doc, at, d)
    elif parser == "thor" and at == "thor:finding":
        _file(doc, d.get("path"))
        f = d.get("file") if isinstance(d.get("file"), dict) else {}
        for k in ("md5", "sha1", "sha256"):
            _set(doc, f"file.hash.{k}", f.get(k))
        _set(doc, "file.size", _int(f.get("size")))
        _set(doc, "rule.name", d.get("rule"))
        _set(doc, "rule.ruleset", "thor")
        _set(doc, "rule.reference", d.get("reference"))

    if parser != "evtx":
        _registry(doc, rec, d)
    _ecs_from_data(doc, d)
    return doc


# A record that names its own standard fields: data.ecs, {ECS name: value} (th_log_load.py's network logs, whose
# fields any log may name). Copied under the objects the DuckDB schema keeps (duckdb_ingest._NORMALIZED_COLUMNS),
# never over what a parser's own branch set; addresses and numbers checked as the branches check them.
ECS_FROM_DATA = ("source", "destination", "user", "url", "rule", "event", "threat", "file")


def _ecs_from_data(doc: dict, d: dict) -> None:
    ecs = d.get("ecs")
    if not isinstance(ecs, dict):
        return
    for k, v in ecs.items():
        if not isinstance(k, str) or k.split(".", 1)[0] not in ECS_FROM_DATA:
            continue
        if k.endswith(".ip"):
            v = _ip(v)
        elif k.endswith((".port", ".bytes", ".packets")):
            v = _int(v if isinstance(v, int) else str(v).strip())
        elif not isinstance(v, (str, int, float)) or isinstance(v, bool):
            continue
        _set(doc, k, v)


def _memory(doc: dict, at: str, d: dict) -> None:
    """memprocfs_parser.py records: the process a record belongs to, connections' endpoints."""
    if at == "memory_process":
        _set(doc, "process.pid", _int(d.get("pid")))
        _set(doc, "process.parent.pid", _int(d.get("ppid")))
        _set(doc, "process.name", d.get("name"))
        _set(doc, "process.executable", d.get("image_path") or d.get("kernel_path"))
        _set(doc, "process.command_line", d.get("command_line"))
        _user(doc, d.get("user"))
    elif at in ("memory_findevil", "memory_network", "memory_service", "memory_module", "memory_unloaded_module",
                "memory_timeline"):
        _set(doc, "process.pid", _int(d.get("pid")))
        _set(doc, "process.name", d.get("process"))
    if at == "memory_findevil":
        yara = (d.get("finding") or "").startswith("YR_") and isinstance(d.get("description"), str)
        # a YARA rule's name, without MemProcFS's match index (" [3750]")
        _set(doc, "rule.name", re.sub(r"\s*\[\d+\]$", "", d["description"]) if yara else d.get("finding"))
    elif at == "memory_network":
        _set(doc, "source.ip", _ip(d.get("src_ip")))
        _set(doc, "source.port", d.get("src_port"))
        _set(doc, "destination.ip", _ip(d.get("dst_ip")))
        _set(doc, "destination.port", d.get("dst_port"))
        _set(doc, "network.transport", (d.get("protocol") or "").lower() or None)
    elif at == "memory_service":
        _set(doc, "process.executable", d.get("image_path"))
    elif at == "memory_driver":
        _file(doc, d.get("path"))


def _message(parser: str, rec: dict, doc: dict) -> str:
    subject = None
    for path in ("process.command_line", "process.executable", "file.path", "url.original",
                 "registry.path", "file.target_path", "process.name", "user.name", "group.name"):
        cur = doc
        for p in path.split("."):
            cur = cur.get(p) if isinstance(cur, dict) else None
        if isinstance(cur, str) and cur:
            subject = cur
            break
    at = rec.get("artifact_type") or parser
    d = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    if isinstance(d.get("summary"), str) and d["summary"]:  # a record that writes its own line (th_log_load.py)
        return f"{at}: {d['summary']}"
    if parser == "mpdetection":
        d = rec.get("data") if isinstance(rec.get("data"), dict) else {}
        if at == "defender:mpdetection_log":
            return f"{at}: {d.get('log_file')} ({d.get('detections')} detections, {d.get('entries')} entries)"
        return f"{at} {d.get('threat')}: {d.get('resource_type')}:{d.get('resource')}"
    if parser == "evtx":
        w = doc.get("winlog", {})
        at = f"{w.get('channel')} {w.get('event_id')}"
    elif parser == "thor" and at == "thor:finding":
        d = rec.get("data") if isinstance(rec.get("data"), dict) else {}
        return f"thor {d.get('level')} ({d.get('score')}): {d.get('rule')} -- {d.get('path')}"
    elif parser == "memprocfs":
        d = rec.get("data") if isinstance(rec.get("data"), dict) else {}
        if at == "memory_timeline":
            return f"memory {d.get('type')} {d.get('action')}: {d.get('text')}"
        if at == "memory_findevil":
            who = f" ({d.get('process')} {d.get('pid')})" if d.get("pid") else ""
            return f"memory_findevil {d.get('finding')}: {d.get('description') or ''}{who}".rstrip(": ")
        if at == "memory_process":
            subject = d.get("command_line") or d.get("image_path") or d.get("kernel_path") or d.get("name")
    return f"{at}: {subject}" if subject else at


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------

def normalize_record(rec: dict, parser: str, zone: Optional[ZoneInfo], zone_name: Optional[str],
                     doc_id_seed: str, stats: dict, ceiling: Optional[str] = None) -> dict:
    at = rec.get("artifact_type")
    data = rec.get("data")
    raw_ts = rec.get("timestamp")
    desc = rec.get("timestamp_desc")
    ts, method, flags = normalize_time(raw_ts, zone, assume_local=parser in LOCAL_TOP_LEVEL_PARSERS)

    from_local = TIMESTAMP_FROM_LOCAL_DATA.get((parser, at))
    if raw_ts is None and from_local and isinstance(data, dict):
        field, label = from_local
        ts, method, flags = normalize_time(data.get(field), zone)
        if ts or method:
            raw_ts, desc = data.get(field), label
    out_of_range_ts = None
    if out_of_range(ts, ceiling):
        out_of_range_ts, ts, flags = ts, None, flags + ["out_of_range"]

    times = []
    for field in LOCAL_DATA_TIMES.get((parser, at), []):
        for v in _get_path(data if isinstance(data, dict) else {}, field):
            if not isinstance(v, str) or not v:
                continue
            utc, m, fl = normalize_time(v, zone)
            entry = {"field": field, "raw": v, "utc": utc, "method": m}
            if fl:
                entry["flags"] = fl
            times.append(entry)

    doc = ecs_fields(parser, rec)
    kind = rec.get("kind")
    ecs_kind = {"event": "event", "config": "state"}.get(kind)
    doc["event"] = {**doc.get("event", {}), "dataset": f"theramin.{parser}", "module": "theramin",
                    **({"kind": ecs_kind} if ecs_kind else {})}
    if rec.get("computer_name"):
        doc.setdefault("host", {})["name"] = rec["computer_name"]
    sg = {
        "parser": parser,
        "artifact_type": at,
        "kind": kind,
        "timestamp_raw": raw_ts if isinstance(raw_ts, str) else (None if raw_ts is None else str(raw_ts)),
        "timestamp_desc": desc,
        "timestamp_method": method,
        "source_tool": rec.get("source_tool"),
        "source_path": rec.get("source_path"),
        "user_raw": rec.get("user"),
        "data": data,
    }
    if parser == "thor" and at == "thor:finding" and isinstance(data, dict):
        sg["alert_level"] = data.get("level")
        doc["event"]["kind"] = "alert"
    if flags:
        sg["timestamp_flags"] = flags
    if out_of_range_ts:
        sg["timestamp_out_of_range"] = out_of_range_ts
    if method in ("local", "local_unconverted"):
        sg["time_zone"] = zone_name
    if times:
        sg["times"] = times
    if parser == "evtx":
        w = doc.get("winlog", {})
        ref = event_reference(w.get("channel"), w.get("provider_name"), w.get("event_id"))
        if ref:
            sg["event_ref"] = ref
    elif isinstance(data, dict) and "key_path" in data:
        ref = registry_reference(rec.get("source_path"), data["key_path"])
        if ref:
            sg["registry_ref"] = ref
    out = {"@timestamp": ts} if ts else {}
    out.update(doc)
    out["message"] = _message(parser, rec, doc)
    out["ecs"] = {"version": ECS_VERSION}
    sg["doc_id"] = hashlib.sha1(doc_id_seed.encode("utf-8", "surrogatepass")).hexdigest()
    out["theramin"] = sg

    stats["timestamp_methods"][method or "none"] = stats["timestamp_methods"].get(method or "none", 0) + 1
    for t in times:
        stats["data_time_methods"][t["method"]] = stats["data_time_methods"].get(t["method"], 0) + 1
    for f in flags:
        stats["dst_flags"][f] = stats["dst_flags"].get(f, 0) + 1
    return out


@contextmanager
def _numbered_lines(path: Path, span: Optional[tuple] = None):
    """(line number, line) of a file, or of one (start, end, first line number) chunk of it, read as text mode
    reads the whole file: universal newlines, so line numbers (and doc_ids) match either way. A .jsonl.zst reads as
    the plain file (zjsonl.py): spans are offsets in its text."""
    if span is None:
        with zjsonl.open_text(path) as f:
            yield enumerate(f, 1)
        return
    start, end, first = span
    text = zjsonl.read_range(path, start, end).decode("utf-8", "surrogateescape")
    yield enumerate(io.StringIO(text, newline=None), first)


# ---------------------------------------------------------------------------
# Parallel: files split at line ends into chunks, one worker process each
# ---------------------------------------------------------------------------

CHUNK_BYTES = 32 << 20
# The functions default to one pass in this process; the command lines (main(), postprocess.py) pass more.
# Workers are spawned, which re-imports the caller's main module: only a script with a __main__ guard can.
CLI_WORKERS = resources.workers()  # TH_WORKERS, else min(4, CPUs)


def _spans(path: Path, chunk_bytes: Optional[int] = None) -> list[tuple[int, int, int]]:
    """(start, end, first line number) chunks, each ending at a newline. Lines counted as text mode counts them
    (\n, \r\n or a lone \r); a chunk never ends inside \r\n, since it ends just after a \n."""
    chunk_bytes = chunk_bytes or CHUNK_BYTES
    if zjsonl.is_zst(path):
        return _zst_spans(path, chunk_bytes)
    size = path.stat().st_size
    bounds = [0]
    with path.open("rb") as f:
        while bounds[-1] + chunk_bytes < size:
            f.seek(bounds[-1] + chunk_bytes)
            f.readline()
            if f.tell() >= size:
                break
            bounds.append(f.tell())
        bounds.append(size)
        spans, line = [], 1
        for start, end in zip(bounds, bounds[1:]):
            spans.append((start, end, line))
            f.seek(start)
            b = f.read(end - start)
            line += b.count(b"\n") + b.count(b"\r") - b.count(b"\r\n")
    return spans


def _zst_spans(path: Path, chunk_bytes: int) -> list:
    """_spans() of a .jsonl.zst: whole frames (each ends at a line end, zjsonl.SeekableWriter), so each chunk is
    decompressed once to count its lines. [None] (one pass) for a .zst without a seek table."""
    ranges = zjsonl.frame_spans(path, chunk_bytes)
    if ranges is None:
        return [None]
    spans, line = [], 1
    for start, end in ranges:
        spans.append((start, end, line))
        b = zjsonl.read_range(path, start, end)
        line += b.count(b"\n") + b.count(b"\r") - b.count(b"\r\n")
    return spans


def _counts() -> dict:
    return {"records": 0, "malformed_lines_skipped": 0, "timestamp_methods": {}, "data_time_methods": {},
            "dst_flags": {}}


def _add_counts(stats: dict, part: dict) -> None:
    """In chunk order, so each dict's keys come out in the order a single pass would have met them."""
    for key, value in part.items():
        if isinstance(value, dict):
            into = stats.setdefault(key, {})
            for k, n in value.items():
                into[k] = into.get(k, 0) + n
        else:
            stats[key] = stats.get(key, 0) + value


def _normalize_part(job: dict) -> dict:
    """One file or chunk -> its own output file; returns its counts. Runs in a worker process."""
    counts = _counts()
    zone = ZoneInfo(job["iana"]) if job["iana"] else None
    path = Path(job["path"])
    docs = _iter_tree_file(path, job["fmt"], job["parser"], job["rel"], job["computer_name"], zone,
                           job["zone_name"], counts, job["span"], job.get("ceiling"))
    if job.get("compress"):
        with zjsonl.SeekableWriter(open(job["out"], "wb")) as raw, \
                io.TextIOWrapper(raw, encoding="utf-8", errors="surrogateescape", newline="\n",
                                 write_through=False) as out:
            for doc in docs:
                out.write(json.dumps(doc, ensure_ascii=False, default=str) + "\n")
        return counts
    with open(job["out"], "w", encoding="utf-8", errors="surrogateescape") as out:
        for doc in docs:
            out.write(json.dumps(doc, ensure_ascii=False, default=str) + "\n")
    return counts


def _normalize_files(files: list[dict], stats: dict, workers: int, done: Callable[[dict, int], None],
                     advance: Optional[Callable[[int, int], None]] = None) -> None:
    """Each file's documents to its out_path (via .tmp), in order; done(file, records) after each.
    advance(input bytes, records) as each piece finishes, in any order (workers: from the pool's thread).
    workers <= 1: one pass per file in this process, as before."""
    if workers <= 1:
        for f in files:
            tmp = f["out_path"].with_name(f["out_path"].name + ".tmp")
            counts = _normalize_part({**f["job"], "span": None, "out": str(tmp)})
            tmp.replace(f["out_path"])
            _add_counts(stats, counts)
            if advance:
                advance(zjsonl.size(f["path"]), counts["records"])
            done(f, counts["records"])
        return
    parts_of = []
    # spawn, not fork: post-processing has DuckDB and Elastic threads running, and a forked child can deadlock
    with ProcessPoolExecutor(max_workers=workers, mp_context=multiprocessing.get_context("spawn")) as pool:
        try:
            for f in files:
                # bitsparser files are one JSON document, not lines
                spans = [None] if f["job"].get("fmt") == "bitsparser" else _spans(f["path"])
                parts = []
                for i, span in enumerate(spans):
                    part = f["out_path"].with_name(f"{f['out_path'].name}.part{i}")
                    future = pool.submit(_normalize_part, {**f["job"], "span": span, "out": str(part)})
                    if advance:
                        size = span[1] - span[0] if span else zjsonl.size(f["path"])
                        future.add_done_callback(
                            lambda fut, size=size: fut.cancelled() or fut.exception() or advance(size, fut.result()["records"]))
                    parts.append((part, future))
                parts_of.append(parts)
            for f, parts in zip(files, parts_of):
                tmp = f["out_path"].with_name(f["out_path"].name + ".tmp")
                records = 0
                for part, future in parts:
                    counts = future.result()
                    _add_counts(stats, counts)
                    records += counts["records"]
                if f["job"].get("compress"):
                    zjsonl.concat([part for part, _ in parts], tmp)  # each part its own frames: one seek table
                else:
                    with tmp.open("wb") as out:
                        for part, _ in parts:
                            with part.open("rb") as src:
                                shutil.copyfileobj(src, out, 16 << 20)
                for part, _ in parts:
                    part.unlink()
                tmp.replace(f["out_path"])
                done(f, records)
        finally:
            for parts in parts_of:
                for part, future in parts:
                    future.cancel()
            pool.shutdown(wait=True)
            for parts in parts_of:
                for part, _ in parts:
                    part.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# theramin case folders: shared-parser JSONL, evtx_dump, Hayabusa
# ---------------------------------------------------------------------------

# source_tool script -> parser name, where it isn't <name>_parser.py.
SOURCE_TOOL_PARSERS = {
    "prefetchruncounts.py": "prefetch", "lnk2j.py": "lnk", "webcache.py": "webcache",
    "hindsight_browser.py": "browser", "iis_log_parser.py": "iis_logs", "log_load.py": "netlog",
}
TREE_SKIP_DIRS = {"Artifact", NORMALIZED_DIR}


def normalizer_hash() -> str:
    """SHA-1 of this file: output written by different normalizer code is
    out of date even if no input changed."""
    return hashlib.sha1(Path(__file__).read_bytes()).hexdigest()


def _tree_candidates(case_dir: Path) -> list[Path]:
    """The files run_tree() may read: .jsonl, .json, no extension, and .jsonl.zst (post-processing compresses the
    parsers' output, zjsonl.py) unless the plain file is there too (then it is the newer)."""
    out = []
    for path in sorted(case_dir.rglob("*")):
        rel_parts = path.relative_to(case_dir).parts
        if not path.is_file() or rel_parts[0] in TREE_SKIP_DIRS:
            continue
        if path.suffix in (".jsonl", ".json", "") or path.name.lower().endswith(".jsonl" + zjsonl.SUFFIX):
            out.append(path)
    return zjsonl.pick(out)


def tree_rel(path: Path, case_dir: Path) -> str:
    """A run_tree() input's name under the case folder, as the plain file's: the same before and after compressing
    (normalize_stats.json's keys, doc_id seeds, Normalized/ file names)."""
    return zjsonl.plain_name(str(path.relative_to(case_dir)))


def tree_is_current(case_dir: Path, output_dir: Optional[Path] = None) -> bool:
    """True when <output_dir>/normalize_stats.json was written by this
    normalizer code, after every input file, from the same set of files."""
    stats_path = (output_dir or case_dir / NORMALIZED_DIR) / "normalize_stats.json"
    if not stats_path.exists():
        return False
    try:
        stats = json.loads(stats_path.read_text())
    except (OSError, json.JSONDecodeError):
        return False
    if stats.get("normalizer_sha1") != normalizer_hash():
        return False
    built = stats_path.stat().st_mtime
    inputs = [p for p in _tree_candidates(case_dir) if classify_file(p)[0]]
    if any(p.stat().st_mtime > built for p in inputs):  # compressing keeps a file's mtime
        return False
    return sorted(tree_rel(p, case_dir) for p in inputs) == sorted(stats.get("files", {}))


def parser_from_source_tool(source_tool: Optional[str]) -> Optional[str]:
    if not isinstance(source_tool, str) or not source_tool.strip():
        return None
    script = source_tool.split()[0]
    if script in SOURCE_TOOL_PARSERS:
        return SOURCE_TOOL_PARSERS[script]
    name = script[:-3] if script.endswith(".py") else script
    return name[:-7] if name.endswith("_parser") else name


# FireEye BitsParser.py (theramin runs it with --carvedb --carveall into
# Persistence/BITS/BitsParser.py-<HOST>.json): json.dumps(indent=4) objects
# one after another, each closed by a "}" line; empty fields are left out.
_BITSPARSER_JOB = {"JobId": "job_id", "JobType": "job_type", "JobPriority": "priority", "JobState": "state",
                   "JobName": "name", "JobDesc": "description", "CommandExecuted": "command",
                   "CommandArguments": "arguments", "OwnerSID": "owner_sid", "Owner": "owner",
                   "CreationTime": "created", "ModifiedTime": "modified", "QueuePath": "queue_path"}
_BITSPARSER_FILE = {"SourceURL": "source_url", "DestFile": "dest_file", "TmpFile": "tmp_file",
                    "DownloadByteSize": "download_size", "TransferByteSize": "transfer_size", "VolumeGUID": "vol_guid"}
_BITSPARSER_KEYS = set(_BITSPARSER_JOB) | {"Carved", "Files"}
BITSPARSER_TOOL = "BitsParser.py (FireEye/Mandiant, --carvedb --carveall)"
BITSPARSER_SOURCE = "ProgramData/Microsoft/Network/Downloader"  # the folder theramin passes as -i


def _iter_bitsparser(f) -> Iterator[Optional[dict]]:
    """Each object in a BitsParser output file; None for one that doesn't parse."""
    buf: list[str] = []
    for line in f:
        if not buf and not line.strip():
            continue
        buf.append(line)
        if line.rstrip("\r\n") == "}":
            try:
                obj = json.loads("".join(buf))
            except json.JSONDecodeError:
                obj = None
            buf = []
            yield obj if isinstance(obj, dict) else None
    if buf:
        yield None


def _is_bitsparser(obj) -> bool:
    return (isinstance(obj, dict) and bool(obj) and set(obj) <= _BITSPARSER_KEYS
            and ("JobId" in obj or "CreationTime" in obj or "Files" in obj))


def bitsparser_records(job: dict, computer_name: Optional[str]) -> list[dict]:
    """One BitsParser job as records shaped like bits_parser.py's: a config
    record (bits:carved_job, or bits:carved_file for a file entry with no job)
    timed by ModifiedTime, plus a bits:carved_job_event per time. A job
    BitsParser didn't carve is bits:bitsparser_job, apart from bits_parser.py's
    bits:job for the same live qmgr.db."""
    carved = job.get("Carved") in (True, "true")
    data: dict = {"carved": carved}
    data.update({ours: job[theirs] for theirs, ours in _BITSPARSER_JOB.items() if theirs in job})
    if isinstance(job.get("Files"), list):
        data["files"] = [{_BITSPARSER_FILE.get(k, k): v for k, v in f.items()}
                         for f in job["Files"] if isinstance(f, dict)]
    prefix = "bits:carved_" if carved else "bits:bitsparser_"
    what = "job" if "job_id" in data else "file"
    source = data.get("queue_path") or BITSPARSER_SOURCE

    def envelope(ts, desc, kind, artifact_type, d):
        return {"timestamp": ts, "timestamp_desc": desc if ts else None, "kind": kind,
                "artifact_type": artifact_type, "computer_name": computer_name, "user": None,
                "source_tool": BITSPARSER_TOOL, "source_path": source, "data": d}

    records = [envelope(data.get("modified"), "Content Modification Time", "config", prefix + what, data)]
    ref = {k: data[k] for k in ("job_id", "name", "command", "arguments", "owner_sid") if k in data}
    if data.get("files"):
        ref["files"] = [{k: f.get(k) for k in ("dest_file", "source_url")} for f in data["files"]]
    for event, field, desc in ((f"{what}_created", "created", "Creation Time"),
                               (f"{what}_modified", "modified", "Content Modification Time")):
        if data.get(field):
            records.append(envelope(data[field], desc, "event", prefix + "job_event",
                                    {"event": event, "carved": carved, **ref}))
    return records


def classify_file(path: Path) -> tuple[Optional[str], Optional[str]]:
    """(format, parser) from a file's first record: ("envelope", parser),
    ("evtx_dump", "evtx"), ("hayabusa", "hayabusa"), ("bitsparser", "bits"),
    or (None, None) for anything else (CSV, text, xlsx, other JSON)."""
    try:
        with zjsonl.open_text(path) as f:
            for line in f:
                if line.strip():
                    break
            else:
                return None, None
        if line.strip() == "{":
            with zjsonl.open_text(path) as f:
                first = next(_iter_bitsparser(f), None)
            return ("bitsparser", "bits") if _is_bitsparser(first) else (None, None)
        rec = json.loads(line)
    except zjsonl.READ_ERRORS:
        return None, None
    if not isinstance(rec, dict):
        return None, None
    if "artifact_type" in rec and "data" in rec:
        return "envelope", parser_from_source_tool(rec.get("source_tool")) or zjsonl.plain_path(path).stem
    if set(rec) == {"Event"} and isinstance(rec["Event"], dict):
        return "evtx_dump", "evtx"
    if {"Timestamp", "RuleTitle", "Level", "Channel", "EventID"} <= set(rec):
        return "hayabusa", "hayabusa"
    return None, None


def _evtx_dump_record(event: dict, computer_name: Optional[str], source_path: str) -> dict:
    """An evtx_dump line wrapped the way evtx_parser.py wraps the same event."""
    system = (event.get("Event") or {}).get("System") or {}
    eid = system.get("EventID")
    eid = eid.get("#text") if isinstance(eid, dict) else eid
    created = ((system.get("TimeCreated") or {}).get("#attributes") or {}).get("SystemTime")
    return {
        "timestamp": created,
        "timestamp_desc": "Creation Time" if created else None,
        "kind": "event",
        "artifact_type": f"evtx:event_id_{eid}" if eid is not None else "evtx:event",
        "computer_name": computer_name,
        "user": None,
        "source_tool": "evtx_dump",
        "source_path": source_path,
        "data": {"event_record_id": system.get("EventRecordID"), "event_id": eid, "event": event},
    }


def _evtx_dump_source(path: Path, computer_name: Optional[str]) -> str:
    """`Security.evtx-<HOST>.jsonl` -> `Security.evtx` (theramin's name)."""
    path = zjsonl.plain_path(path)
    name = path.name
    suffix = f"-{computer_name}.jsonl" if computer_name else ".jsonl"
    return name[: -len(suffix)] if name.endswith(suffix) else path.stem


def hayabusa_document(rec: dict, computer_name: Optional[str], seed: str, stats: dict) -> dict:
    """One Hayabusa alert as an ECS alert document."""
    ts, method, _ = normalize_time(rec.get("Timestamp"), None, assume_local=False)
    doc: dict = {}
    _set(doc, "rule.name", rec.get("RuleTitle"))
    _set(doc, "rule.id", rec.get("RuleID"))
    _set(doc, "rule.ruleset", "hayabusa")
    _set(doc, "rule.reference", rec.get("RuleFile"))
    tags = [t for t in (rec.get("MitreTags") or []) if isinstance(t, str) and re.match(r"^T\d{4}(\.\d{3})?$", t)]
    _set(doc, "threat.technique.id", tags)
    _set(doc, "winlog.channel", rec.get("Channel"))
    _set(doc, "winlog.computer_name", rec.get("Computer"))
    _set(doc, "winlog.record_id", _int(rec.get("RecordID")))
    if rec.get("EventID") is not None:
        _set(doc, "winlog.event_id", str(rec["EventID"]))
        _set(doc, "event.code", str(rec["EventID"]))
    doc["event"] = {**doc.get("event", {}), "kind": "alert", "dataset": "theramin.hayabusa", "module": "theramin"}
    if computer_name:
        doc["host"] = {"name": computer_name}
    level = rec.get("Level")
    out = {"@timestamp": ts} if ts else {}
    out.update(doc)
    out["message"] = f"{level}: {rec.get('RuleTitle')}"
    out["ecs"] = {"version": ECS_VERSION}
    out["theramin"] = {
        "parser": "hayabusa", "artifact_type": "hayabusa:alert", "kind": "alert",
        "alert_level": level, "timestamp_raw": rec.get("Timestamp"), "timestamp_desc": "Event Time",
        "timestamp_method": method, "source_tool": "hayabusa", "source_path": rec.get("EvtxFile"),
        "user_raw": None, "data": rec,
        "doc_id": hashlib.sha1(seed.encode("utf-8", "surrogatepass")).hexdigest(),
    }
    key = method or "none"
    stats["timestamp_methods"][key] = stats["timestamp_methods"].get(key, 0) + 1
    return out


def _iter_tree_file(path: Path, fmt: str, parser: str, rel: str, computer_name: Optional[str],
                    zone: Optional[ZoneInfo], zone_name: Optional[str], stats: dict,
                    span: Optional[tuple] = None, ceiling: Optional[str] = None) -> Iterator[dict]:
    evtx_source = _evtx_dump_source(path, computer_name) if fmt == "evtx_dump" else None
    if fmt == "bitsparser":
        with zjsonl.open_text(path) as f:
            for n, job in enumerate(_iter_bitsparser(f), 1):
                if job is None:
                    stats["malformed_lines_skipped"] += 1
                    continue
                for i, rec in enumerate(bitsparser_records(job, computer_name)):
                    stats["records"] += 1
                    seed = f"{computer_name}|{rel}|{n}.{i}|{json.dumps(job, sort_keys=True)}"
                    yield normalize_record(rec, parser, zone, zone_name, seed, stats, ceiling)
        return
    with _numbered_lines(path, span) as lines:
        for lineno, line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                stats["malformed_lines_skipped"] += 1
                continue
            if not isinstance(rec, dict):
                stats["malformed_lines_skipped"] += 1
                continue
            stats["records"] += 1
            seed = f"{computer_name}|{rel}|{lineno}|{line}"
            if fmt == "hayabusa":
                yield hayabusa_document(rec, computer_name, seed, stats)
                continue
            if fmt == "evtx_dump":
                rec = _evtx_dump_record(rec, computer_name, evtx_source)
            yield normalize_record(rec, parser, zone, zone_name, seed, stats, ceiling)


def run_tree(case_dir: Path, output_dir: Optional[Path] = None, computer_name: Optional[str] = None,
             progress: Optional[Callable[[dict], None]] = None, workers: int = 1, compress: bool = False) -> dict:
    """
    Normalizes a theramin case folder (/cases/<HOST>): every JSONL under it
    except Artifact/ and Normalized/, identified by content (classify_file).
    Output is flat, one file per input, named by its path with `/` as
    `__`. The computer name is the folder's (theramin's case_dir is
    <dest>/<comp_name>) unless given. progress({"bytes", "records"}) gets
    the input bytes and records done so far, as each piece finishes.
    compress: each output as <name>.jsonl.zst (zjsonl.py), else <name>.jsonl; the other one of the two, from an
    earlier run, is deleted. Inputs are read either way (a .jsonl.zst as its plain file).
    """
    computer_name = computer_name or case_dir.name
    out_dir = output_dir or case_dir / NORMALIZED_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    files = []
    for path in _tree_candidates(case_dir):
        fmt, parser = classify_file(path)
        if fmt:
            files.append((path, fmt, parser))
    zone_name = iana = None
    for path, fmt, parser in files:
        if parser == "system_config":
            zone_name, iana = time_zone_from_file(path)
            if zone_name:
                break
    zone = ZoneInfo(iana) if iana else None
    if zone_name and not iana:
        log.warning("Time zone %r has no IANA mapping; local times stay unconverted", zone_name)
    ceiling = time_ceiling([p for p, _, _ in files])
    stats = {
        "case_dir": str(case_dir), "computer_name": computer_name, "layout": "theramin",
        "normalizer_sha1": normalizer_hash(), "files_total": len(files), "time_ceiling": ceiling,
        "input_bytes": sum(zjsonl.size(p) for p, _, _ in files),
        "time_zone": zone_name, "iana_time_zone": iana,
        "files": {}, "records": 0, "malformed_lines_skipped": 0,
        "timestamp_methods": {}, "data_time_methods": {}, "dst_flags": {},
    }
    jobs = []
    for path, fmt, parser in files:
        rel = tree_rel(path, case_dir)
        plain_out = out_dir / (rel.replace("/", "__") + ("" if rel.endswith(".jsonl") else ".jsonl"))
        out_path = plain_out.with_name(plain_out.name + zjsonl.SUFFIX) if compress else plain_out
        jobs.append({"path": path, "out_path": out_path, "rel": rel, "job": {
            "path": str(path), "fmt": fmt, "parser": parser, "rel": rel, "computer_name": computer_name,
            "iana": iana, "zone_name": zone_name, "compress": compress, "ceiling": ceiling}})

    def done(f: dict, records: int) -> None:
        stats["files"][f["rel"]] = {"format": f["job"]["fmt"], "parser": f["job"]["parser"], "records": records,
                                    "bytes": zjsonl.size(f["path"])}
        other = (f["out_path"].with_name(zjsonl.plain_name(f["out_path"].name)) if compress
                 else f["out_path"].with_name(f["out_path"].name + zjsonl.SUFFIX))
        other.unlink(missing_ok=True)  # the same output in the other form, from an earlier run

    so_far = {"bytes": 0, "records": 0}
    lock = threading.Lock()

    def advance(size: int, records: int) -> None:
        with lock:
            so_far["bytes"] += size
            so_far["records"] += records
            progress(dict(so_far))

    _normalize_files(jobs, stats, workers, done, advance if progress else None)
    (out_dir / "normalize_stats.json").write_text(json.dumps(stats, indent=2))
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Normalize a host folder's parser output into ECS documents under Normalized/.")
    parser.add_argument("case_dir", type=Path, help="A host folder: <case>/<HOST>")
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("--output-dir", type=Path, default=None, help="Default: <case_dir>/Normalized")
    parser.add_argument("--workers", type=int, default=CLI_WORKERS,
                        help=f"Worker processes (default {CLI_WORKERS}; 1: one pass in this process)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    stats = run_tree(args.case_dir, output_dir=args.output_dir, computer_name=args.comp_name, workers=args.workers)
    print(f"normalize: {stats['records']} records from {len(stats['files'])} files -> "
          f"{args.output_dir or args.case_dir / NORMALIZED_DIR} (time zone: {stats['time_zone']} -> {stats['iana_time_zone']}; "
          f"timestamps: {stats['timestamp_methods']})", file=sys.stderr)


if __name__ == "__main__":
    main()
