"""Reading a host's records from its DuckDB file into the dict the sections build from."""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
try:
    from theramin_core.core.parsers.webserver.iis_log_parser import WEB_DEFAULT_ROOTS, WEB_FILE, web_file_signals
except ImportError:  # installed in /opt/venv/bin beside the other th_ copies
    from th_iis_log_parser import WEB_DEFAULT_ROOTS, WEB_FILE, web_file_signals
try:
    import duckdb
except ImportError:  # reported by main()
    duckdb = None

from theramin_core.core.resources import limit_duckdb

from .domain_controller import read_dc_auth
from .lateral import read_lateral
from .linux import read_kinds, read_linux
from .netlogs import read_netlogs
from ._common import (
    REC_LIMIT, rec,
    ACCOUNT_EVENTS, ALERT_LEVELS, ALERT_LIMIT, RULE_ALERT_LIMIT, DEFENDER_EVENTS, LSM, RCM, RDPCLIENT, RDPCORE, STORE_NAME,
    SYSMON_CHANNEL, _SERVICE_START, _alert_details, _dt, _first, _int, _is_system_account, _json,
    _memory_processes,
)


ARTIFACT_TYPES = (
    "defender:mpdetection", "defender:mpdetection_log", "other:group_policy_history", "system_config:ntds_parameters", "amcache:generic",
    "software:os_version", "network:computer_name", "system_config:timezone",
    "system_config:shutdown_timestamp", "system_config:power_configuration", "system_config:source_os", "security:last_logged_on_user",
    "network:tcpip_interface", "network:network_card", "network:interface_setup", "network:profile",
    "network:signature",
    "security:terminal_server", "security:rdp_tcp", "security:terminal_services_policy",
    "security:uac_configuration", "security:lsa", "security:wdigest_configuration",
    "security:defender_setting", "security:defender_policy", "security:defender_realtime_protection_policy",
    "security:defender_exclusion", "security:powershell_logging_policy", "security:powershell_execution_policy",
    "software:installed_program", "software:msi_product", "amcache:application",
    "sam:user_account", "sam:alias", "security:user_profile",
    "security:audit_policy",
    "scheduled_task:xml", "scheduled_task:registry_taskcache", "scheduled_task:taskcache_tree_only",
    "network:rdp_client_mru", "network:rdp_client_server",
    "shimcache", "shellbag",
    "prefetch_metadata", "prefetch_run_event", "amcache:file", "bam", "dam", "pca:app_launch", "pca:general_db_entry",
    "windows_service", "windows_service_dll", "startup_file", "startup_lnk_file",
    "user_activity:userassist", "user_activity:recent_doc", "user_activity:comdlg32", "user_activity:typed_path",
    "user_activity:wordwheel_query", "user_activity:ie_typed_url", "user_activity:recent_app_item",
    "user_activity:mountpoints2", "recyclebin:deleted_item",
    "user_activity:feature_usage", "user_activity:feature_usage_created",
    "system_config:backup_restore_exclusion", "other:vss_diag_systemrestore", "thirdparty:spp_licensing_clients",
    "thirdparty:system_restore_config",
    "lsa_secrets:secret", "lsa_secrets:cached_domain_credential",
    "activitiescache:activity",
    "applications:office_mru", "applications:paint_recent_file", "applications:mmc_recent_console",
    "applications:regedit_last_key", "applications:word_reading_location", "thirdparty:sevenzip_history",
    "usb:usb_device", "usb:usbstor_device", "usb:portable_device", "usb:ide_storage_device", "usb:mounted_device",
    "usb:bluetooth_paired_device",
    "usrclass:muicache", "user_activity:audio_policy_app", "execution:heap_leak_detection", "execution:heap_leak_diagnosed_app",
    "thirdparty:sysinternals_tool_usage", "execution:ras_tracing", "amcache:driver_binary", "powershell:history_command",
    "ssh:known_host", "ssh:authorized_key", "ssh:config_block", "setupapi:section",
    "bits:job", "bits:orphaned_file", "bits:carved_job", "bits:carved_file", "bits:bitsparser_job",
    "memory_system", "memory_parse_run", "memory_process", "memory_findevil", "memory_network", "memory_dns_cache",
    "memory_service", "memory_driver", "memory_scheduled_task", "memory_module", "memory_unloaded_module", "memory_prefetch",
    "memory_handle", "pdb_symbol",
)
# Every record type under these prefixes (autostart_parser.py has ~25).
ARTIFACT_PREFIXES = ("appx:", "autostart:", "registry_deleted:", "registry_replay:", "wmi:", "web_root:", "web_log:", "iis_log_file", "iis_log_run", "group_policy:", "dns_server:", "hosts_file:", "adcs:request", "rdp_bitmap_cache:")

TASK_CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"
# (channel, event ID): (section, name). 4624/4625 only with LogonType 10.
EVENTS = {
    (TASK_CHANNEL, 106): ("tasks", "Task registered"), (TASK_CHANNEL, 140): ("tasks", "Task updated"),
    (TASK_CHANNEL, 141): ("tasks", "Task deleted"), (TASK_CHANNEL, 142): ("tasks", "Task disabled"),
    ("Security", 4698): ("tasks", "Scheduled task created"), ("Security", 4699): ("tasks", "Scheduled task deleted"),
    ("Security", 4700): ("tasks", "Scheduled task enabled"), ("Security", 4701): ("tasks", "Scheduled task disabled"),
    ("Security", 4702): ("tasks", "Scheduled task updated"),
    ("Security", 4624): ("rdp", "Logon (type 10, RemoteInteractive)"),
    ("Security", 4625): ("rdp", "Failed logon (type 10)"),
    ("Security", 4778): ("rdp", "Session reconnected"), ("Security", 4779): ("rdp", "Session disconnected"),
    (LSM, 21): ("rdp", "Session logon succeeded"), (LSM, 23): ("rdp", "Session logoff succeeded"),
    (LSM, 24): ("rdp", "Session disconnected"), (LSM, 25): ("rdp", "Session reconnection succeeded"),
    (RCM, 1149): ("rdp", "Network authentication succeeded"),
    (RDPCORE, 131): ("rdp", "Connection source IP"),
    (RDPCLIENT, 1024): ("rdp", "Outbound: client connecting to server"),
    (RDPCLIENT, 1102): ("rdp", "Outbound: multi-transport connection to server"),
}
# Task Scheduler 200 (action started) is summarized per task, not listed.
TASK_RUN = (TASK_CHANNEL, 200)


def _tie_by(doc: str) -> str:
    """The record ID as the last ORDER BY key of a newest-records list (records in the same second came back in any
    order, so a rebuild of unchanged data changed the page); none when the table has no doc_id (\"null\")."""
    return "" if doc == "null" else f", {doc}"


def _none_first(t: tuple) -> tuple:
    """A sort key for tuples that may hold None (a host with no computer_name): None before any string."""
    return tuple((x is not None, "" if x is None else x) for x in t)


def _file_unnamed(d: dict, name: str) -> None:
    """d[None] (results for records with no computer_name) moved to d[name]: added to what is there -- a list
    extended, a dict's keys merged the same way -- or moved whole."""
    if None not in d:
        return
    unnamed = d.pop(None)
    if name not in d:
        d[name] = unnamed
        return
    d[name] = _merged(d[name], unnamed)


def _merged(a, b):
    if isinstance(a, list) and isinstance(b, list):
        return a + b
    if isinstance(a, dict) and isinstance(b, dict):
        out = a.copy()  # a defaultdict stays one (the per-host artifact lists are read as missing -> [])
        for k, v in b.items():
            out[k] = _merged(out[k], v) if k in out else v
        return out
    if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool):
        return a + b
    return a


def read_database(db: Path) -> tuple[dict[str, dict[str, list[dict]]], dict[str, dict[str, str]], Optional[str]]:
    """({computer: {artifact_type: [record]}}, {computer: {sid: name}}, error)."""
    if duckdb is None:
        return {}, {}, f"duckdb is not installed in {sys.executable}"
    try:
        con = duckdb.connect(str(db), read_only=True)
        limit_duckdb(con)
    except Exception as exc:  # noqa: BLE001 -- locked by a writer, not a DuckDB file, ...
        return {}, {}, f"{type(exc).__name__}: {exc}"
    try:
        columns = {r[0] for r in con.execute("select column_name from (describe records)").fetchall()}
        extra = ", times" if "times" in columns else ", null"
        doc = "doc_id" if "doc_id" in columns else "null"
        placeholders = ", ".join("?" for _ in ARTIFACT_TYPES)
        rows = con.execute(
            "select computer_name, artifact_type, timestamp, timestamp_desc, \"user\", source_path, data"
            f"{extra}, {doc} from records where artifact_type in ({placeholders})"
            + "".join(" or artifact_type like ?" for _ in ARTIFACT_PREFIXES),
            list(ARTIFACT_TYPES) + [f"{x}%" for x in ARTIFACT_PREFIXES]).fetchall()
        by_host: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
        for comp, at, ts, desc, user, src, data, times, doc_id in rows:
            data = data if isinstance(data, dict) else (_json(data) or {})
            by_host[comp or db.parent.name][at].append({
                "timestamp": ts, "timestamp_desc": desc, "user": user, "source_path": src,
                "data": {k: _json(v) for k, v in data.items()}, "times": _json(times) or [], "_doc": doc_id})
        events: dict[str, list[dict]] = defaultdict(list)
        runs: dict[str, list[dict]] = defaultdict(list)
        _read_events(con, events, runs)
        detections = _read_detections(con, columns)
        bulk = _read_bulk(con, columns)
        for comp, parts in _read_highlights(con, columns).items():
            for key, items in parts.items():
                bulk[comp][key] = items
        for comp, items in _read_event_types(con, columns).items():
            bulk[comp]["_event_types"] = items
        try:  # the System page's start/stop history only
            for comp, items in _read_power_events(con, columns).items():
                bulk[comp]["_power_events"] = items
        except Exception as exc:  # noqa: BLE001
            print(f"case_report.py: start/stop events not read: {type(exc).__name__}: {exc}", file=sys.stderr)
        for comp, items in _read_registry_refs(con, columns).items():
            bulk[comp]["_registry_refs"] = items
        writable, mft_entries = _read_writable(con)
        for comp, items in writable.items():
            bulk[comp]["_writable"] = items
        for comp, n in mft_entries.items():
            bulk[comp]["_mft_entries"] = n
        try:  # each host's kind (windows, linux, network): which pages it gets
            kinds = read_kinds(con)
        except Exception as exc:  # noqa: BLE001
            print(f"case_report.py: host kinds not read: {type(exc).__name__}: {exc}", file=sys.stderr)
            kinds = {}
        for comp, kind in kinds.items():
            bulk[comp]["_kind"] = kind
        # Each of these is one page's table: a failure is logged and leaves that table empty, not the summary unwritten.
        for key, reader in (("_linux", lambda: read_linux(con, kinds)), ("_netlogs", lambda: read_netlogs(con)),("_web", lambda: _read_web(con, by_host)), ("_store_copies", lambda: _read_store_copies(con)),
                            ("_amcache_orphans", lambda: _read_amcache_orphans(con)), ("_sources", lambda: _read_sources(con)),
                            ("_shadow", lambda: _read_shadow(con, columns)),
                            ("_appx_events", lambda: _read_appx_events(con, columns)),
                            ("_dc_auth", lambda: read_dc_auth(con)), ("_lateral", lambda: read_lateral(con))):
            try:
                for comp, items in reader().items():
                    bulk[comp][key] = items
            except Exception as exc:  # noqa: BLE001
                print(f"case_report.py: {key[1:]} not read: {type(exc).__name__}: {exc}", file=sys.stderr)
        try:  # needs the host's memory processes (by_host) for its window
            for comp, parts in _read_memory_timeline(con, by_host).items():
                bulk[comp].update(parts)
        except Exception as exc:  # noqa: BLE001
            print(f"case_report.py: memory timeline not read: {type(exc).__name__}: {exc}", file=sys.stderr)
        try:  # after _web: requests for its files that stand out are always listed
            for comp, items in _read_web_logs(con, by_host, bulk).items():
                bulk[comp]["_weblogs"] = items
        except Exception as exc:  # noqa: BLE001
            print(f"case_report.py: web logs not read: {type(exc).__name__}: {exc}", file=sys.stderr)
        try:
            sessions, sessions_error = _read_sessions(con), None
        except Exception as exc:  # noqa: BLE001 -- the rest of the page doesn't depend on it
            sessions, sessions_error = {}, f"{type(exc).__name__}: {exc}"
        for comp, items in sessions.items():
            bulk[comp]["_sessions"] = items
        sid_names: dict[str, dict[str, str]] = defaultdict(dict)
        if "ecs_user" in columns:
            # SIDs the event logs name (4624's target user and the like), most frequent name per SID.
            for comp, sid, name, domain, n in con.execute(
                    "select computer_name, ecs_user->>'id', ecs_user->>'name', ecs_user->>'domain', count(*) "
                    "from records where parser = 'evtx' and (ecs_user->>'id') like 'S-1-5-21-%' "
                    "and (ecs_user->>'name') is not null group by all order by 5").fetchall():
                sid_names[comp][sid] = f"{domain}\\{name}" if domain else name
        # A record with no computer_name (a host with no system_config output) comes back from every query above
        # under None: filed under the database's folder name, as the records query does and as th_case_query.py and
        # case_mcp.py name it. Left under None, sorting the hosts beside named ones failed.
        fallback = db.parent.name
        for d in (by_host, events, runs, detections, bulk, sid_names):
            _file_unnamed(d, fallback)
        if sessions_error:
            for comp in by_host:
                by_host[comp]["_sessions"] = {"logons": [], "events": [], "error": sessions_error}
        for comp, items in events.items():
            by_host[comp]["_events"] = items
        for comp, items in runs.items():
            by_host[comp]["_task_runs"] = items
        for comp, det in detections.items():
            by_host[comp]["_detections"] = det
        for comp, parts in bulk.items():
            for key, items in parts.items():
                by_host[comp][key] = items
        return by_host, sid_names, None
    except Exception as exc:  # noqa: BLE001
        return {}, {}, f"{type(exc).__name__}: {exc}"
    finally:
        con.close()


# json_extract_string, not ->: DuckDB evaluates the filter on every row, and
# `->` fails on records whose `event` value isn't an object.
_CHANNEL = "json_extract_string(data['event'], '$.Event.System.Channel')"
_DATA_FIELD = "json_extract_string(data['event'], '$.Event.EventData.{}')"


def _s(field: str, col: str = "data") -> str:
    return f"json_extract_string({col}['{field}'], '$')"


def _event_id(v: Any) -> Optional[str]:
    """EventID as text; an EventID with Qualifiers comes as {"#attributes": ..., "#text": n}."""
    v = _json(v)
    if isinstance(v, dict):
        v = v.get("#text")
    return None if v is None else str(v)


def _read_detections(con, columns: set) -> dict:
    """{computer: {"rules": [...], "alerts": [...], "alert_total": {...}}} from Hayabusa and THOR (counted per
    rule, critical/high listed)."""
    out: dict[str, dict] = defaultdict(lambda: {"rules": [], "alerts": [], "alert_total": {}})
    when = ("coalesce(strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ'), timestamp)" if "timestamp_utc" in columns
            else "timestamp")
    engines = {
        "hayabusa": dict(title=_s("RuleTitle"), level=f"lower({_s('Level')})", channel=_s("Channel"),
                         event_id=_s("EventID"), tags="data['MitreTags']", ref=_s("RuleFile"), rule_id=_s("RuleID"),
                         details="data['AllFieldInfo']"),
        # THOR / THOR Lite (thor_parser.py): one record per finding, its highest-scoring reason as the rule, the
        # level from the score; the module (Filescan, LogScan, DumpScan) where an event log's channel goes.
        "thor": dict(title=_s("rule"), level=f"lower({_s('level')})", channel=_s("module"), event_id="null",
                     tags="data['tags']", ref=_s("reference"), rule_id="null",
                     details="data['Details']"),
    }
    for engine, f in engines.items():
        parsers = {"thor": ("thor",)}.get(engine, ("hayabusa",))
        where = f"parser in ({', '.join(repr(x) for x in parsers)})" + (" and artifact_type = 'thor:finding'" if engine == "thor" else "")
        engine_rules: list[tuple[tuple, dict]] = []
        for comp, title, level, channel, eid, ref, rule_id, n, first, last, tags in con.execute(
                f"select computer_name, {f['title']}, {f['level']}, {f['channel']}, {f['event_id']}, {f['ref']}, "
                f"{f['rule_id']}, count(*), min({when}), max({when}), any_value({f['tags']}) "
                f"from records where {where} group by all" " order by all").fetchall():
            rule = {"engine": engine, "rule": title, "level": level, "channel": channel,
                    "event_id": _event_id(eid), "reference": ref, "rule_id": rule_id,
                    "count": n, "first": first,
                    "last": last, "tags": _json(tags) or []}
            out[comp]["rules"].append(rule)
            engine_rules.append(((comp, title, level, channel, eid, ref, rule_id), rule))
            totals = out[comp]["alert_total"].setdefault(engine, {})
            totals[level] = totals.get(level, 0) + n
        # Each rule row's newest alerts, whole: partitioned by the same columns the rows are grouped by.
        group = f"computer_name, {f['title']}, {f['level']}, {f['channel']}, {f['event_id']}, {f['ref']}, {f['rule_id']}"
        doc_id = "doc_id" if "doc_id" in columns else "null"
        # Newest first at full precision (`when` is whole seconds), then doc_id: a fixed choice among alerts of one
        # time, the same from a host's own file as from a shared one.
        newest = ("timestamp_utc desc nulls last, " if "timestamp_utc" in columns else "") + f"{when} desc nulls last, {doc_id}"
        samples: dict[tuple, list] = defaultdict(list)
        for *key, ts, doc, path, data in con.execute(
                f"select * exclude (a_n) from (select {group}, {when} a_time, {doc_id}, source_path, data, row_number() over "
                f"(partition by {group} order by {newest}) a_n from records where {where}) "
                f"where a_n <= {RULE_ALERT_LIMIT}").fetchall():
            samples[tuple(key)].append({"time": ts, "doc_id": doc, "source_path": path,
                                        "data": {k: _json(v) for k, v in (data if isinstance(data, dict) else {}).items()}})
        for key, rule in engine_rules:
            rule["samples"] = samples.get(key, [])
        levels = ", ".join(repr(x) for x in ALERT_LEVELS)
        for comp, ts, title, level, channel, eid, details, computer, doc in con.execute(
                f"select computer_name, a_time, a_title, a_level, a_channel, a_eid, a_details, a_computer, a_doc from ("
                f"select computer_name, {when} a_time, {f['title']} a_title, {f['level']} a_level, {doc_id} a_doc, "
                f"{f['channel']} a_channel, {f['event_id']} a_eid, {f['details']} a_details, "
                f"{_s('Computer') if engine == 'hayabusa' else 'null'} a_computer, row_number() over "
                f"(partition by computer_name order by {when} desc) a_n from records "
                f"where {where} and {f['level']} in ({levels})) where a_n <= {ALERT_LIMIT}").fetchall():
            out[comp]["alerts"].append({"engine": engine, "time": ts, "rule": title, "level": level,
                                        "channel": channel, "event_id": _event_id(eid), "computer": computer,
                                        "details": _alert_details(details), "doc_id": doc})
    return out


def _j(col: str, path: str) -> str:
    return f"json_extract_string({col}, '{path}')"


def _read_bulk(con, columns: set) -> dict:
    """LNK files, jump-list entries, browser history and SRUM, read field by
    field (their records carry whole parsed shortcuts or run to 100,000s)."""
    out: dict[str, dict] = defaultdict(lambda: defaultdict(list))
    when = ("coalesce(strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ'), timestamp)" if "timestamp_utc" in columns
            else "timestamp")
    info, extra, payload = "data['link_info']", "data['extra']", "data['data']"
    doc = "doc_id" if "doc_id" in columns else "null"  # each row's record, for the page's record dialog
    lnk = {"target": f"coalesce({_j(info, '$.local_base_path')}, "
                     f"{_j(extra, '$.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_unicode')}, "
                     f"{_j(payload, '$.relative_path')})",
           "args": _j("data['data']", "$.command_line_arguments"),
           "workdir": _j("data['data']", "$.working_directory"),
           "lnk_created": _j("data['source_macb']", "$.created"), "lnk_modified": _j("data['source_macb']", "$.modified"),
           "target_created": _j("data['header']", "$.creation_time"), "target_modified": _j("data['header']", "$.modified_time"),
           "target_accessed": _j("data['header']", "$.accessed_time"), "size": _j("data['header']", "$.file_size"),
           "drive_type": _j("data['link_info']", "$.location_info.drive_type"),
           "serial": _j("data['link_info']", "$.location_info.drive_serial_number"),
           "volume_label": _j("data['link_info']", "$.location_info.volume_label"),
           "net_name": _j("data['link_info']", "$.location_info.net_name"),
           "machine": _j("data['extra']", "$.DISTRIBUTED_LINK_TRACKER_BLOCK.machine_identifier")}
    cols = ", ".join(f"{v} as {k}" for k, v in lnk.items())
    cur = con.execute(f"select computer_name, \"user\", source_path, {cols}, {doc} as _doc from records where artifact_type = 'lnk_file'")
    names = [d[0] for d in cur.description]
    for row in cur.fetchall():
        d = dict(zip(names[1:], row[1:]))
        out[row[0]]["_lnk"].append({k: v for k, v in d.items() if k != "_doc"} | rec(d))
    jl = {"path": _s("path"), "last_modified": _s("last_modified"), "app_id": _s("app_id"), "type": _s("jumplist_type"),
          "pinned": _s("pinned"), "interactions": _s("interaction_count"), "hostname": _s("hostname"),
          "mru_position": _s("mru_position"),
          "lnk_target": _j("data['lnk']", "$.link_info.local_base_path"),
          "lnk_args": _j("data['lnk']", "$.data.command_line_arguments")}
    cols = ", ".join(f"{v} as {k}" for k, v in jl.items())
    cur = con.execute(f"select computer_name, \"user\", source_path, {cols}, {doc} as _doc from records where artifact_type = 'jumplist_entry'")
    names = [d[0] for d in cur.description]
    for row in cur.fetchall():
        d = dict(zip(names[1:], row[1:]))
        out[row[0]]["_jumplist"].append({k: v for k, v in d.items() if k != "_doc"} | rec(d))

    # Browser: Hindsight (theramin's `browser`) when a host has it, else the
    # native chrome parser -- a host may have both for the same profiles.
    hindsight = {c for (c,) in con.execute(
        "select distinct computer_name from records where parser = 'browser' "
        "and artifact_type = 'chrome:history:page_visited'" " order by all").fetchall()}
    for comp, parser, user, src, ts, url, title, count, doc_id in con.execute(
            f"select computer_name, parser, \"user\", source_path, {when}, {_s('url')}, {_s('title')}, "
            f"{_s('visit_count')}, {doc} from records where artifact_type = 'chrome:history:page_visited' "
            f"and parser in ('browser', 'chrome')").fetchall():
        if (parser == "browser") != (comp in hindsight):
            continue
        out[comp]["_visits"].append({"user": user, "time": ts, "url": url, "title": title, "visit_count": count,
                                     "browser": _browser_name(src), **rec({"_doc": doc_id})})
    for comp, user, src, ts, url, container, doc_id in con.execute(
            f"select computer_name, \"user\", source_path, coalesce({_s('access_time')}, {when}), {_s('url')}, "
            f"{_s('container_name')}, {doc} from records where artifact_type = 'webcache:container' "
            f"and ({_s('container_name')} = 'History' or {_s('container_name')} like 'MSHist%')").fetchall():
        m = re.match(r"^(?:Visited|[A-Za-z]+):\s*([^@]*)@(.*)$", url or "")
        out[comp]["_visits"].append({"user": user or (m.group(1) if m else None), "time": ts, "url": m.group(2) if m else url,
                                     "title": None, "visit_count": None, "browser": f"IE/Edge WebCache ({container})",
                                     **rec({"_doc": doc_id})})
    for comp, parser, user, src, ts, url, target, received, total, referrer, interp, doc_id in con.execute(
            f"select computer_name, parser, \"user\", source_path, {when}, {_s('url')}, "
            f"coalesce({_s('target_path')}, {_s('value')}), {_s('received_bytes')}, {_s('total_bytes')}, "
            f"coalesce({_s('referrer')}, {_s('tab_url')}), {_s('interpretation')}, {doc} from records "
            f"where artifact_type = 'chrome:history:file_downloaded' and parser in ('browser', 'chrome')").fetchall():
        if (parser == "browser") != (comp in hindsight):
            continue
        out[comp]["_downloads"].append({"user": user, "time": ts, "url": url, "target": target, "received": received,
                                        "total": total, "referrer": referrer, "browser": _browser_name(src),
                                        "internal": "Internal API" in (interp or ""), **rec({"_doc": doc_id})})
    for comp, user, ts, url, filename, doc_id in con.execute(
            f"select computer_name, \"user\", coalesce({_s('access_time')}, {when}), {_s('url')}, {_s('cached_filename')}, {doc} "
            f"from records where artifact_type = 'webcache:container' and {_s('container_name')} = 'iedownload'").fetchall():
        if not filename:  # the container's own entries carry neither the file nor its URL
            continue
        out[comp]["_downloads"].append({"user": user, "time": ts, "url": url, "target": filename, "received": None,
                                        "total": None, "referrer": None, "browser": "IE/Edge WebCache", "internal": False,
                                        **rec({"_doc": doc_id})})
    for comp, user, src, name, ext_id, version, desc, doc_id in con.execute(
            f"select computer_name, \"user\", source_path, {_s('name')}, {_s('ext_id')}, {_s('version')}, "
            f"{_s('description')}, {doc} from records where artifact_type = 'chrome:extension:installed'").fetchall():
        out[comp]["_extensions"].append({"user": user, "name": name, "id": ext_id, "version": version,
                                         "description": desc, "browser": _browser_name(src), **rec({"_doc": doc_id})})

    # SRUM, summed per application and user (or per network).
    for comp, app, user, n, first, last, docs, fg_read, fg_written, bg_read, bg_written, fg_cycles, bg_cycles, face in con.execute(
            f"select computer_name, {_s('application')}, {_s('user_identifier')}, count(*), min({when}), max({when}), "
            f"list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], "
            + ", ".join(f"sum(try_cast({_s(k)} as hugeint))" for k in (
                "foreground_bytes_read", "foreground_bytes_written", "background_bytes_read", "background_bytes_written",
                "foreground_cycle_time", "background_cycle_time", "face_time"))
            + " from records where artifact_type = 'srum:application_resource_usage' group by all" " order by all").fetchall():
        out[comp]["_srum_apps"].append({"application": app, "user": user, "records": n, "first": first, "last": last,
                                        "fg_read": _int(fg_read), "fg_written": _int(fg_written),
                                        "bg_read": _int(bg_read), "bg_written": _int(bg_written),
                                        "fg_cycles": _int(fg_cycles), "bg_cycles": _int(bg_cycles), "face_time": _int(face),
                                        **rec(*({"_doc": d} for d in docs or []))})
    for comp, app, user, n, first, last, docs, sent, received, networks in con.execute(
            f"select computer_name, {_s('application')}, {_s('user_identifier')}, count(*), min({when}), max({when}), "
            f"list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], "
            f"sum(try_cast({_s('bytes_sent')} as hugeint)), sum(try_cast({_s('bytes_received')} as hugeint)), "
            f"list(distinct {_s('l2_profile_name')}) from records where artifact_type = 'srum:network_data_usage' "
            f"group by all" " order by all").fetchall():
        out[comp]["_srum_net_apps"].append({"application": app, "user": user, "records": n, "first": first, "last": last,
                                            "sent": _int(sent), "received": _int(received),
                                            "networks": sorted(x for x in networks or [] if x),
                                            **rec(*({"_doc": d} for d in docs or []))})
    for comp, docs, profile, luid, n, first, last, seconds in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], {_s('l2_profile_name')}, {_s('interface_luid')}, count(*), "
            f"min(coalesce({_s('connect_start_time')}, {when})), max({when}), "
            f"sum(try_cast({_s('connected_time')} as hugeint)) from records "
            f"where artifact_type = 'srum:network_connectivity_usage' group by all" " order by all").fetchall():
        out[comp]["_srum_networks"].append({"profile": profile, "interface_luid": luid, "records": n, "first": first,
                                            "last": last, "seconds": _int(seconds), **rec(*({"_doc": d} for d in docs or []))})
    seconds = ("in_focus_s", "user_input_s", "keyboard_input_s", "mouse_input_s", "audio_in_s", "audio_out_s")
    for comp, docs, app, user, n, first, last, last_end, duration, *secs in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], {_s('application')}, {_s('user_identifier')}, count(*), min({when}), max({when}), "
            f"max({_s('end_time')}), sum(try_cast({_s('duration_ms')} as hugeint)), "
            + ", ".join(f"sum(try_cast({_s(k)} as hugeint))" for k in seconds)
            + " from records where artifact_type = 'srum:app_timeline' group by all" " order by all").fetchall():
        out[comp]["_srum_timeline"].append({"application": app, "user": user, "records": n, "first": first, "last": last,
                                            "last_end": last_end, "duration_ms": _int(duration),
                                            **{k: _int(v) for k, v in zip(seconds, secs)}, **rec(*({"_doc": d} for d in docs or []))})
    for comp, docs, app, user, n, first, last, payload, types in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], {_s('application')}, {_s('user_identifier')}, count(*), min({when}), max({when}), "
            f"sum(try_cast({_s('payload_size')} as hugeint)), list(distinct {_s('notification_type')}) from records "
            f"where artifact_type = 'srum:push_notification' group by all" " order by all").fetchall():
        out[comp]["_srum_push"].append({"application": app, "user": user, "records": n, "first": first, "last": last,
                                        "payload": _int(payload), "types": sorted(x for x in types or [] if x is not None), **rec(*({"_doc": d} for d in docs or []))})
    energy = ("event_timestamp", "state_transition", "charge_level", "designed_capacity", "full_charged_capacity",
              "cycle_count", "active_ac_time", "active_dc_time", "active_discharge_time", "active_energy",
              "cs_ac_time", "cs_dc_time", "cs_discharge_time", "cs_energy")
    cur = con.execute(f"select computer_name, artifact_type, {doc} as _doc, {when} as recorded, "
                      + ", ".join(f"{_s(k)} as {k}" for k in energy)
                      + " from records where artifact_type in ('srum:energy_usage', 'srum:energy_usage_lt')")
    names = [d[0] for d in cur.description]
    for row in cur.fetchall():
        e = dict(zip(names[1:], row[1:]))
        e["long_term"] = e.pop("artifact_type") == "srum:energy_usage_lt"
        e |= rec({"_doc": e.pop("_doc")})
        out[row[0]]["_srum_energy"].append(e)
    for comp, docs, app, user, n, first, last, start, end in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], {_s('application')}, {_s('user_identifier')}, count(*), min({when}), max({when}), "
            f"min({_s('start_time')}), max({_s('end_time')}) from records where artifact_type = 'srum:vfuprov' "
            f"group by all" " order by all").fetchall():
        out[comp]["_srum_vfuprov"].append({"application": app, "user": user, "records": n, "first": first, "last": last,
                                           "first_start": start, "last_end": end, **rec(*({"_doc": d} for d in docs or []))})
    for comp, docs, app, user, n, first, last in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], {_s('application')}, {_s('user_identifier')}, count(*), min({when}), max({when}) "
            f"from records where artifact_type = 'srum:energy_estimation' group by all" " order by all").fetchall():
        out[comp]["_srum_estimation"].append({"application": app, "user": user, "records": n, "first": first, "last": last, **rec(*({"_doc": d} for d in docs or []))})
    for comp, docs, app, user, tag, n, first, last in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], {_s('application')}, {_s('user_identifier')}, {_s('tag')}, count(*), min({when}), "
            f"max({when}) from records where artifact_type = 'srum:tagged_energy' group by all" " order by all").fetchall():
        out[comp]["_srum_tagged"].append({"application": app, "user": user, "tag": tag, "records": n, "first": first, "last": last, **rec(*({"_doc": d} for d in docs or []))})
    # SDP (Server 2016+): each volume's and disk's newest sizes, CPU per AppId. SDP Network's values aren't plausible
    # byte counts (bytes in + bytes out never equals the total, read as integers or as doubles), so it isn't shown.
    for comp, docs, at, app, n, first, last, total, used, size, cpu in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], artifact_type, {_s('application')}, count(*), min({when}), max({when}), "
            f"arg_max({_s('total')}, {when}), arg_max({_s('used')}, {when}), arg_max({_s('size_in_bytes')}, {when}), "
            f"sum(try_cast({_s('processor_time')} as hugeint)) from records "
            f"where artifact_type in ('srum:sdp_volume', 'srum:sdp_physical_disk', 'srum:sdp_cpu') group by all" " order by all").fetchall():
        out[comp]["_srum_sdp"].append({"table": at.split(":", 1)[1], "application": app, "records": n, "first": first,
                                       "last": last, "total": _int(total), "used": _int(used), "size": _int(size),
                                       "processor_time": _int(cpu), **rec(*({"_doc": d} for d in docs or []))})

    # Security-log logons, counted per account, type and source.
    def ed(field):
        return f"json_extract_string(data['event'], '$.Event.EventData.{field}')"
    security = f"{_CHANNEL} = 'Security'"
    for comp, docs, domain, user, sid, ltype, ip, ws, process, package, n, first, last in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], {ed('TargetDomainName')}, {ed('TargetUserName')}, {ed('TargetUserSid')}, {ed('LogonType')}, "
            f"{ed('IpAddress')}, {ed('WorkstationName')}, trim({ed('LogonProcessName')}), {ed('AuthenticationPackageName')}, "
            f"count(*), min({when}), max({when}) from records where artifact_type = 'evtx:event_id_4624' and {security} "
            f"group by all" " order by all").fetchall():
        out[comp]["_logons"].append({"domain": domain, "user": user, "sid": sid, "logon_type": ltype, "ip": ip, "workstation": ws,
                                     "process": process, "package": package, "count": n, "first": first, "last": last, **rec(*({"_doc": d} for d in docs or []))})
    for comp, docs, domain, user, ltype, ip, ws, status, sub, process, n, first, last in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], {ed('TargetDomainName')}, {ed('TargetUserName')}, {ed('LogonType')}, {ed('IpAddress')}, "
            f"{ed('WorkstationName')}, {ed('Status')}, {ed('SubStatus')}, {ed('ProcessName')}, count(*), min({when}), max({when}) "
            f"from records where artifact_type = 'evtx:event_id_4625' and {security} group by all" " order by all").fetchall():
        out[comp]["_logon_failures"].append({"domain": domain, "user": user, "logon_type": ltype, "ip": ip, "workstation": ws,
                                             "status": status, "sub_status": sub, "process": process, "count": n,
                                             "first": first, "last": last, **rec(*({"_doc": d} for d in docs or []))})
    for comp, docs, sdom, suser, tdom, tuser, server, process, ip, n, first, last in con.execute(
            f"select computer_name, list({doc} order by {when} desc nulls last{_tie_by(doc)})[1:{REC_LIMIT}], {ed('SubjectDomainName')}, {ed('SubjectUserName')}, {ed('TargetDomainName')}, "
            f"{ed('TargetUserName')}, {ed('TargetServerName')}, {ed('ProcessName')}, {ed('IpAddress')}, count(*), "
            f"min({when}), max({when}) from records where artifact_type = 'evtx:event_id_4648' and {security} group by all" " order by all").fetchall():
        out[comp]["_explicit_logons"].append({"subject": "\\".join(x for x in (sdom, suser) if x), "target": "\\".join(x for x in (tdom, tuser) if x),
                                              "server": server, "process": process, "ip": ip, "count": n, "first": first, "last": last, **rec(*({"_doc": d} for d in docs or []))})
    wanted = ", ".join(f"'evtx:event_id_{i}'" for i in ACCOUNT_EVENTS)
    for comp, ts, at, fields in con.execute(
            f"select computer_name, a_time, artifact_type, a_fields from (select computer_name, {when} a_time, artifact_type, "
            f"json_extract(data['event'], '$.Event.EventData') a_fields, row_number() over (partition by computer_name "
            f"order by {when} desc) a_n from records where artifact_type in ({wanted}) and {security}) "
            f"where a_n <= {ALERT_LIMIT * 10}").fetchall():
        f = _json(fields)
        out[comp]["_account_events"].append({"time": ts, "event_id": int(at.rsplit("_", 1)[1]), "fields": f if isinstance(f, dict) else {}})
    return out


# Logon sessions: interactive logons, and network / network-cleartext / new-credential logons that ran
# processes (type 8: IIS basic authentication, LDAP simple binds -- 326 on TESTDC02). Logon IDs restart at
# boot, so an event belongs to a logon only between its 4624 and its logoff, the ID's next 4624 or the next
# boot (4608), whichever comes first.
SESSION_LOGON_TYPES = ("2", "3", "7", "8", "9", "10", "11", "12", "13")
SESSION_PROCESS_ONLY_TYPES = ("3", "8", "9")
SYSTEM_LOGON_IDS = ("", "0x0", "0x3e7", "0x3e4", "0x3e5", "0x3e3")


def _read_sessions(con) -> dict:
    """{computer: {"logons": [...], "events": [...]}}; an event's key is its logon's: the 4624's doc_id (rowid only in
    a database without one). Not the rowid, which a rebuild changes (a host's own file vs. the shared one): the key is
    in session links and in the rows' flag IDs."""
    out: dict[str, dict] = defaultdict(lambda: {"logons": [], "events": []})
    has_doc_id = "doc_id" in {r[0] for r in con.execute("select column_name from (describe records)").fetchall()}
    keys: dict[int, str] = {}
    channels = f"('Security', '{SYSMON_CHANNEL}')"
    def ed(field):
        return f"json_extract_string(data['event'], '$.Event.EventData.{field}')"
    try:
        con.execute(
            f"create temp table _s_ev as select computer_name comp, try_cast(timestamp as timestamptz) ts, artifact_type atype, {_CHANNEL} channel, "
            f"lower(coalesce({ed('LogonId')}, '')) lid, lower(coalesce({ed('SubjectLogonId')}, '')) slid, "
            f"lower(coalesce({ed('TargetLogonId')}, '')) tlid, upper({ed('ProcessGuid')}) pg, "
            f"upper({ed('SourceProcessGuid')}) spg, {ed('LogonType')} ltype, rowid rid, timestamp tstext from records "
            f"where artifact_type like 'evtx:event_id_%' and {_CHANNEL} in {channels}")
        types = ", ".join(f"'{t}'" for t in SESSION_LOGON_TYPES)
        system = ", ".join(f"'{t}'" for t in SYSTEM_LOGON_IDS)
        process_only = ", ".join(f"'{t}'" for t in SESSION_PROCESS_ONLY_TYPES)
        con.execute(
            "create temp table _s_proc as select comp, ts, lid, pg from _s_ev where atype = 'evtx:event_id_1' "
            f"and channel = '{SYSMON_CHANNEL}' and lid not in ({system}) union all "
            "select comp, ts, case when tlid not in ('', '0x0') then tlid else slid end, null from _s_ev "
            "where atype = 'evtx:event_id_4688' and channel = 'Security'")
        con.execute(
            "create temp table _s_logon as with b as (select comp, ts from _s_ev where atype = 'evtx:event_id_4608' "
            "and channel = 'Security'), l0 as (select comp, ts t0, tstext t0text, tlid lid, ltype, rid, "
            "lead(ts) over (partition by comp, tlid order by ts) nxt from _s_ev "
            f"where atype = 'evtx:event_id_4624' and channel = 'Security' and tlid not in ({system}) and ltype in ({types})), "
            "l as (select l0.comp, t0, t0text, lid, ltype, rid, least(nxt, (select min(b.ts) from b where b.comp = l0.comp "
            "and b.ts > l0.t0)) nxt from l0), "
            "o as (select l.rid, arg_min(o.tstext, o.ts) t1text, min(o.ts) t1 from l join _s_ev o on o.comp = l.comp "
            "and o.tlid = l.lid and o.atype in ('evtx:event_id_4634', 'evtx:event_id_4647') and o.channel = 'Security' "
            "and o.ts >= l.t0 and (l.nxt is null or o.ts <= l.nxt) group by l.rid) "
            "select l.*, o.t1, o.t1text from l left join o on o.rid = l.rid "
            f"where l.ltype not in ({process_only}) or exists (select 1 from _s_proc p where p.comp = l.comp "
            "and p.lid = l.lid and p.ts >= l.t0 and (l.nxt is null or p.ts < l.nxt))")
        window = "e.ts >= s.t0 and (coalesce(s.t1, s.nxt) is null or e.ts <= coalesce(s.t1, s.nxt))"
        con.execute(
            "create temp table _s_pg as select distinct s.comp, s.rid, e.pg from _s_logon s "
            f"join _s_ev e on e.comp = s.comp and e.lid = s.lid and e.atype = 'evtx:event_id_1' and e.channel = '{SYSMON_CHANNEL}' "
            f"and {window}")
        fields = (f"{ed('TargetUserName')}, {ed('TargetDomainName')}, {ed('TargetUserSid')}, {ed('IpAddress')}, "
                  f"{ed('WorkstationName')}, trim({ed('LogonProcessName')}), {ed('AuthenticationPackageName')}, "
                  f"lower({ed('TargetLinkedLogonId')}), {ed('ElevatedToken')}")
        key = "r.doc_id" if has_doc_id else "null"
        for comp, rid, lid, t0, ltype, t1, user, domain, sid, ip, ws, process, package, linked, elevated, doc in con.execute(
                f"select s.comp, s.rid, s.lid, s.t0text, s.ltype, s.t1text, {fields}, {key} from _s_logon s "
                "join records r on r.rowid = s.rid" " order by all").fetchall():
            keys[rid] = doc or str(rid)
            if _is_system_account(user, domain):
                continue
            out[comp]["logons"].append({"key": keys[rid], "logon_id": lid, "start": t0, "end": t1, "logon_type": ltype,
                                        "user": user, "domain": domain, "sid": sid, "ip": ip, "workstation": ws,
                                        "process": process, "package": package, "linked_id": linked,
                                        "elevated": {"%%1842": True, "%%1843": False}.get(elevated)})
        for comp, key, ts, at, channel, provider, fields_json, how in con.execute(
                "with m as (select s.comp, s.rid skey, e.rid, 'logon ID' how from _s_logon s "
                "join _s_ev e on e.comp = s.comp and e.channel = 'Security' and e.atype <> 'evtx:event_id_4624' "
                f"and (e.slid = s.lid or e.tlid = s.lid) and {window} "
                "union all select s.comp, s.rid, e.rid, 'logon ID' from _s_logon s join _s_ev e "
                f"on e.comp = s.comp and e.lid = s.lid and e.channel = '{SYSMON_CHANNEL}' and {window} "
                "union all select g.comp, g.rid, e.rid, 'process' from _s_pg g join _s_ev e "
                f"on e.comp = g.comp and e.channel = '{SYSMON_CHANNEL}' and e.lid = '' and (e.pg = g.pg or e.spg = g.pg)) "
                "select m.comp, m.skey, r.timestamp, r.artifact_type, "
                f"{_CHANNEL}, json_extract_string(r.data['event'], '$.Event.System.Provider.#attributes.Name'), "
                "json_extract(r.data['event'], '$.Event.EventData'), min(m.how) "
                "from m join records r on r.rowid = m.rid group by all" " order by all").fetchall():
            f = _json(fields_json)
            out[comp]["events"].append({"key": keys.get(key, str(key)), "time": ts, "event_id": int(at.rsplit("_", 1)[1]), "channel": channel,
                                        "provider": provider, "fields": f if isinstance(f, dict) else {}, "how": how})
    finally:
        for t in ("_s_pg", "_s_logon", "_s_proc", "_s_ev"):
            con.execute(f"drop table if exists {t}")
    return out


# Folders a normal user can create files or folders in by default. Starting
# list: api0cradle's UltimateAppLockerByPassList (Generic-AppLockerbypasses.md,
# accesschk on Windows 10 1803). Checked against the real DACLs ($Secure, read
# with dissect.ntfs) of TESTPC03 (Windows 11 22621) and TESTDC02 (Server 2019
# 17763): Users, Authenticated Users, Everyone or Interactive may add files or
# subfolders to each one present on them, and also to System32\Tasks, the
# volume root and ProgramData; FxsTmp, MachineKeys and Tasks_Migrated were
# absent from both. PerfLogs and inetpub aren't writable on either.
WRITABLE_WINDOWS_DIRS = tuple(tuple(d.split("/")) for d in (
    "windows/tasks", "windows/temp", "windows/tracing", "windows/registration/crmlog",
    "windows/system32/fxstmp", "windows/system32/com/dmp", "windows/system32/microsoft/crypto/rsa/machinekeys",
    "windows/system32/spool/printers", "windows/system32/spool/servers", "windows/system32/spool/drivers/color",
    "windows/system32/tasks", "windows/system32/tasks_migrated", "windows/syswow64/fxstmp", "windows/syswow64/com/dmp",
    "windows/syswow64/tasks/microsoft/windows/synccenter", "windows/syswow64/tasks/microsoft/windows/pla/system"))
# ProgramData's own subfolders that Users can't write to on either image (its
# third-party folders differ: VMware's and WinaeroTweaker's are writable,
# Package Cache isn't), with the two writable ones under Microsoft.
PROGRAMDATA_PROTECTED = {"microsoft", "package cache", "packages", "softwaredistribution", "usoprivate", "ssh",
                         "regid.1991-06.com.microsoft", "windowsholographicdevices", "start menu", "templates",
                         "desktop", "documents", "application data"}
PROGRAMDATA_OPEN = {("microsoft", "devicesync"), ("microsoft", "user account pictures")}
# What Windows itself puts at the volume root: any other folder there was made by someone.
ROOT_DEFAULT = {"windows", "program files", "program files (x86)", "programdata", "users", "perflogs", "inetpub",
                "system volume information", "recovery", "boot", "documents and settings", "config.msi", "found.000"}
ROOT_FILES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp", "dumpstack.log", "bootmgr",
              "bootnxt", "boottel.dat"}


def _writable_place(path: str) -> Optional[tuple[str, str]]:
    """(kind, folder) for a $MFT full_path ('Users/Public/x.exe') in a
    user-writable folder, else None."""
    parts = path.split("/")
    low = [p.lower() for p in parts]
    if len(parts) == 1:
        if not low[0] or low[0] in ROOT_FILES or low[0].startswith(("$", "[", ".")):
            return None
        return "Volume root", "\\"
    top = low[0]
    if top == "users":
        if low[1] == "public":
            return "Users\\Public", "\\".join(parts[:3] if len(parts) > 3 else parts[:2])
        if len(low) > 5 and low[2:5] == ["appdata", "local", "temp"]:
            return "User Temp", "\\".join(parts[:5])
        if len(low) > 3 and low[2] == "downloads":
            return "User Downloads", "\\".join(parts[:3])
        return None
    if top == "windows":
        for d in WRITABLE_WINDOWS_DIRS:
            if len(low) > len(d) and tuple(low[:len(d)]) == d:
                return "Windows", "\\".join(parts[:len(d)])
        return None
    if top == "programdata":
        if len(low) == 2:
            return "ProgramData", parts[0]
        if tuple(low[1:3]) in PROGRAMDATA_OPEN and len(low) > 3:
            return "ProgramData", "\\".join(parts[:3])
        if low[1] in PROGRAMDATA_PROTECTED:
            return None
        return "ProgramData", "\\".join(parts[:2])
    if top in ROOT_DEFAULT or top.startswith(("$", "[")):
        return None
    return "Root folder", parts[0]


# Extension records aren't files: extension_of, or (older output) no $SI.
MFT_FILE = "json_extract_string(data['extension_of'], '$') is null and json_extract_string(data['si_created'], '$') is not null"


def _read_writable(con) -> tuple[dict, dict]:
    """Every $MFT file entry (live or deleted) in a user-writable folder, and
    each computer's $MFT entry count."""
    out: dict[str, list] = defaultdict(list)
    system = "json_extract_string(data['volume'], '$') is null"  # other volumes' $MFT (data.volume) aren't "writable" places
    counts = dict(con.execute(f"select computer_name, count(*) from records where artifact_type = 'mft_entry' and {system} group by 1" " order by all").fetchall())
    path = "json_extract_string(data['full_path'], '$')"
    low = f"lower({path})"
    windows = " or ".join(f"starts_with({low}, '{'/'.join(d)}/')" for d in WRITABLE_WINDOWS_DIRS)
    has_doc = "doc_id" in {r[0] for r in con.execute("select column_name from (describe records)").fetchall()}
    for comp, full, deleted, size, created, modified, fn_created, doc_id in con.execute(
            f"select computer_name, {path}, {_s('is_deleted')}, {_s('file_size')}, {_s('si_created')}, "
            f"{_s('si_modified')}, {_s('fn_created')}, {'doc_id' if has_doc else 'null'} from records "
            f"where artifact_type = 'mft_entry' and {system} and {MFT_FILE} "
            f"and coalesce({_s('is_directory')}, 'false') <> 'true' and ("
            f"starts_with({low}, 'users/public/') or regexp_matches({low}, '^users/[^/]+/(appdata/local/temp|downloads)/') "
            f"or starts_with({low}, 'programdata/') or {windows} "
            f"or not (starts_with({low}, 'windows/') or starts_with({low}, 'program files') or starts_with({low}, 'users/') "
            f"or starts_with({low}, '[') or starts_with({low}, '$')))").fetchall():
        place = _writable_place(full or "")
        if place:
            out[comp].append({"path": full, "kind": place[0], "folder": place[1], "deleted": deleted == "true",
                              "size": _int(size), "created": created, "modified": modified, "fn_created": fn_created,
                              **rec({"_doc": doc_id})})
    return out, counts


def _web_roots(by_host: dict, comps) -> list[dict]:
    """Each computer's web roots: its web_roots records, else WEB_DEFAULT_ROOTS. `vol` is "" for the
    Windows volume, else the drive letter; None when the path's drive couldn't be worked out."""
    roots = []
    for comp in comps:
        recs = [r for at, rs in by_host.get(comp, {}).items() if at.startswith("web_root:") for r in rs]
        for r in recs:
            d = r["data"]
            drive, system = d.get("drive"), d.get("system_drive") or "C:"
            vol = None if not drive else ("" if drive == system else drive)
            roots.append({"comp": comp, "source": d.get("source"), "name": d.get("name"), "vdir": d.get("virtual_directory_path"),
                          "path": d.get("path") or d.get("path_as_written"), "vol": vol, "drive": drive or None,
                          "prefix": (d.get("volume_path") or "").lower().strip("\\"), "listed": True})
        if not recs:
            roots += [{"comp": comp, "source": src, "name": name, "vdir": None, "path": "C:\\" + path, "vol": "",
                       "drive": "C:", "prefix": path.lower(), "listed": False} for src, name, path in WEB_DEFAULT_ROOTS]
    return roots


def _read_web(con, by_host: dict) -> dict:
    """{computer: {"roots": [...], "files": [...], "volumes": {vol: $MFT entries}}}: every web root with what its
    volume's $MFT holds under it -- entries, files per creation day, and the web content files."""
    volumes: dict = defaultdict(dict)
    for comp, vol, n in con.execute("select computer_name, json_extract_string(data['volume'], '$'), count(*) from records "
                                    "where artifact_type = 'mft_entry' group by all" " order by all").fetchall():
        volumes[comp][vol or ""] = n
    # key: a host with no computer_name comes back as None (read_database files it under the folder's name after)
    roots = _web_roots(by_host, sorted(set(by_host) | set(volumes), key=lambda c: _none_first((c,))))
    out: dict = {comp: {"roots": [], "files": [], "volumes": volumes.get(comp, {})} for comp in {r["comp"] for r in roots}}
    keys = sorted({(r["comp"], r["vol"], r["prefix"]) for r in roots if r["vol"] is not None and r["prefix"]
                   and r["vol"] in volumes.get(r["comp"], {})}, key=_none_first)
    found: dict = defaultdict(lambda: {"entries": 0, "files": 0, "days": Counter(), "web": []})
    if keys:
        con.execute("create or replace temp table _w_roots (comp varchar, vol varchar, prefix varchar)")
        con.executemany("insert into _w_roots values (?, ?, ?)", keys)
        under = ("from (select computer_name, coalesce(json_extract_string(data['volume'], '$'), '') vol, data, "
                 "lower(replace(json_extract_string(data['full_path'], '$'), '/', '\\')) p from records "
                 f"where artifact_type = 'mft_entry' and {MFT_FILE}) m join _w_roots r on m.computer_name = r.comp and m.vol = r.vol "
                 "and (m.p = r.prefix or starts_with(m.p, r.prefix || '\\'))")
        isdir = f"coalesce({_s('is_directory', 'm.data')}, 'false') = 'true'"
        day = f"left(coalesce({_s('fn_created', 'm.data')}, {_s('si_created', 'm.data')}), 10)"
        for comp, vol, prefix, d, n, files in con.execute(
                f"select r.comp, r.vol, r.prefix, {day}, count(*), count(*) filter (where not {isdir}) {under} group by all" " order by all").fetchall():
            f = found[(comp, vol, prefix)]
            f["entries"] += n
            f["files"] += files
            f["days"][d] += files
        for comp, vol, prefix, full, deleted, size, si, fn in con.execute(
                f"select r.comp, r.vol, r.prefix, json_extract_string(m.data['full_path'], '$'), {_s('is_deleted', 'm.data')}, "
                f"{_s('file_size', 'm.data')}, {_s('si_created', 'm.data')}, {_s('fn_created', 'm.data')} {under} "
                f"where not {isdir} and regexp_matches(m.p, ?)", [WEB_FILE.pattern]).fetchall():
            found[(comp, vol, prefix)]["web"].append({"full": full, "deleted": deleted == "true", "size": _int(size),
                                                       "si_created": si, "fn_created": fn})
    for r in roots:
        f = found.get((r["comp"], r["vol"], r["prefix"]))
        out[r["comp"]]["roots"].append({**{k: v for k, v in r.items() if k != "comp"}, "found": f})
    return out


# IIS and HTTP.sys log file names (iis_log_parser.LOG_NAME) in $MFT full paths, and any .log under a configured
# log folder (Exchange's own logs have other names).
WEB_LOG_NAME = r"(^|/)((u_)?(ex|in|nc)[0-9]{4,8}|(u_)?extend[0-9]+|httperr[0-9]+)\.log$"
WEB_REQUEST_LIMIT = 5000  # per host, newest first; with every request for a file that stands out and every one from its client IPs
WEB_PIVOT_LIMIT = 20000


def _flagged_web_files(web: dict) -> list[dict]:
    """The Web server files page's files that stand out, from _read_web's output (not changed)."""
    out = []
    for r in web.get("roots", []):
        f = r.get("found")
        if f:
            for w, signals in zip(f["web"], web_file_signals(f["web"], f["files"], f["days"])):
                if signals:
                    out.append({"path": (r["drive"] or "C:") + "\\" + (w["full"] or "").replace("/", "\\"), "signals": signals})
    return out


def _read_web_logs(con, by_host: dict, bulk: dict) -> dict:
    """{computer: {"mft_logs": [...], "folder_files": {...}, "requests": [...], "requests_total": n}}."""
    out: dict = defaultdict(lambda: {"mft_logs": [], "folder_files": {}, "requests": [], "requests_total": 0})
    path = "json_extract_string(data['full_path'], '$')"
    for comp, vol, full, deleted, size, created, modified in con.execute(
            f"select computer_name, json_extract_string(data['volume'], '$'), {path}, {_s('is_deleted')}, {_s('file_size')}, "
            f"{_s('si_created')}, {_s('si_modified')} from records where artifact_type = 'mft_entry' "
            f"and coalesce({_s('is_directory')}, 'false') <> 'true' and regexp_matches(lower({path}), ?)", [WEB_LOG_NAME]).fetchall():
        out[comp]["mft_logs"].append({"vol": vol or "", "path": (full or "").replace("/", "\\"), "deleted": deleted == "true",
                                      "size": _int(size), "created": created, "modified": modified})
    folders = []
    for comp, types in by_host.items():
        for at, rs in types.items():
            if at.startswith("web_log:"):
                for r in rs:
                    d = r["data"]
                    if d.get("drive") and d.get("volume_path"):
                        vol = "" if d["drive"] == (d.get("system_drive") or "C:") else d["drive"]
                        folders.append((comp, vol, d["volume_path"].lower()))
    if folders:
        con.execute("create or replace temp table _wl_dirs (comp varchar, vol varchar, prefix varchar)")
        con.executemany("insert into _wl_dirs values (?, ?, ?)", sorted(set(folders), key=_none_first))
        for comp, vol, prefix, n, size in con.execute(
                "select d.comp, d.vol, d.prefix, count(*), sum(try_cast(json_extract_string(m.data['file_size'], '$') as bigint)) "
                "from (select computer_name, coalesce(json_extract_string(data['volume'], '$'), '') vol, data, "
                "lower(replace(json_extract_string(data['full_path'], '$'), '/', '\\')) p from records where artifact_type = 'mft_entry') m "
                "join _wl_dirs d on m.computer_name = d.comp and m.vol = d.vol and starts_with(m.p, d.prefix || '\\') "
                "where ends_with(m.p, '.log') and coalesce(json_extract_string(m.data['is_directory'], '$'), 'false') <> 'true' "
                "group by all" " order by all").fetchall():
            out[comp]["folder_files"][f"{vol}|{prefix}"] = {"files": n, "size": _int(size)}
    if not con.execute("select count(*) from records where artifact_type in ('iis_request', 'httperr_entry')").fetchone()[0]:
        return out
    req = "artifact_type in ('iis_request', 'httperr_entry')"
    for comp, n in con.execute(f"select computer_name, count(*) from records where {req} group by 1" " order by all").fetchall():
        out[comp]["requests_total"] = n
    cols = "computer_name, artifact_type, timestamp, data"
    for comp in list(out):
        flagged = _flagged_web_files((bulk.get(comp) or {}).get("_web") or {})
        paths = {f["path"].lower(): f for f in flagged}
        names = {f["path"].rsplit("\\", 1)[-1].lower(): f for f in flagged}
        seen, rows = set(), []

        def add(rs, why=None):
            for _, at, ts, data in rs:
                d = data if isinstance(data, dict) else (_json(data) or {})
                d = {k: _json(v) for k, v in d.items()}
                key = (d.get("log_file"), d.get("line"))
                if key not in seen:
                    seen.add(key)
                    rows.append({"type": at, "time": ts, "data": d})

        if names:
            con.execute("create or replace temp table _wl_names (name varchar)")
            con.executemany("insert into _wl_names values (?)", [[n] for n in names])
            add(con.execute(f"select {cols} from records where computer_name = ? and artifact_type = 'iis_request' and "
                            "lower(regexp_extract(json_extract_string(data['cs-uri-stem'], '$'), '[^/]*$')) in (select name from _wl_names)",
                            [comp]).fetchall())
        hits = []
        for r in rows:
            d = r["data"]
            stem = d.get("cs-uri-stem") or ""
            f = paths.get((d.get("mapped_path") or "").lower()) if d.get("mapped_path") else names.get(stem.rsplit("/", 1)[-1].lower())
            if f:
                r["for_file"], r["by"] = f["path"], "path" if d.get("mapped_path") else "name"
                hits.append(r)
        rows[:] = hits
        seen.clear()
        seen.update((r["data"].get("log_file"), r["data"].get("line")) for r in rows)
        ips = sorted({r["data"].get("c-ip") for r in rows if r["data"].get("c-ip")})
        if ips:
            con.execute("create or replace temp table _wl_ips (ip varchar)")
            con.executemany("insert into _wl_ips values (?)", [[ip] for ip in ips])
            add(con.execute(f"select {cols} from records where computer_name = ? and {req} and "
                            "json_extract_string(data['c-ip'], '$') in (select ip from _wl_ips) order by timestamp limit ?",
                            [comp, WEB_PIVOT_LIMIT]).fetchall())
        add(con.execute(f"select {cols} from records where computer_name = ? and {req} order by timestamp desc limit ?",
                        [comp, WEB_REQUEST_LIMIT]).fetchall())
        out[comp]["requests"] = rows
        out[comp]["pivot_ips"] = ips
    return out


def _read_store_copies(con) -> dict:
    """{computer: [$MFT entries named like a credential store]}, live and deleted, on every volume."""
    out: dict = defaultdict(list)
    for comp, full, vol, deleted, size, si, fn, mod in con.execute(
            f"select computer_name, json_extract_string(data['full_path'], '$'), json_extract_string(data['volume'], '$'), "
            f"{_s('is_deleted')}, {_s('file_size')}, {_s('si_created')}, {_s('fn_created')}, {_s('si_modified')} from records "
            f"where artifact_type = 'mft_entry' and coalesce({_s('is_directory')}, 'false') <> 'true' "
            f"and regexp_matches(lower(json_extract_string(data['full_path'], '$')), ?)", [STORE_NAME.pattern]).fetchall():
        out[comp].append({"full": full or "", "volume": vol, "deleted": deleted == "true", "size": _int(size),
                          "si_created": si, "fn_created": fn, "modified": mod})
    return out


def _read_sources(con) -> dict:
    """{computer: [(artifact_type, filename, records)]}: the Normalized/ file each artifact type's records came from
    (the summary's "Source files" under each page)."""
    out: dict[str, list] = defaultdict(list)
    if "filename" not in {r[0] for r in con.execute("select column_name from (describe records)").fetchall()}:
        return out
    for comp, at, name, n in con.execute(
            "select computer_name, artifact_type, filename, count(*) from records "
            "where filename is not null group by all order by all").fetchall():
        out[comp].append((at, name, n))
    return out


def _read_amcache_orphans(con) -> dict:
    """{computer: [Root\\Orphan entries]}, each with the Windows volume's $MFT entry of the same number."""
    out: dict = defaultdict(list)
    for comp, key, vol, ref, entry, seq, values, kt, mseq, mpath, mdel in con.execute(
            f"with o as (select computer_name comp, {_s('entry_key')} k, {_s('volume_id')} vol, {_s('file_reference')} fref, "
            f"try_cast({_s('mft_entry')} as bigint) e, try_cast({_s('mft_sequence')} as bigint) sq, data['values'] v, "
            f"{_s('key_last_write_time')} kt from records where artifact_type = 'amcache:orphan'), "
            f"m as (select computer_name comp, try_cast({_s('entry_id')} as bigint) e, try_cast({_s('sequence')} as bigint) sq, "
            f"json_extract_string(data['full_path'], '$') p, {_s('is_deleted')} d from records where artifact_type = 'mft_entry' "
            f"and json_extract_string(data['volume'], '$') is null and try_cast({_s('entry_id')} as bigint) in (select e from o)) "
            f"select o.comp, o.k, o.vol, o.fref, o.e, o.sq, o.v, o.kt, m.sq, m.p, m.d from o left join m on o.comp = m.comp and o.e = m.e" " order by all").fetchall():
        out[comp].append({"key": key, "volume_id": vol, "reference": ref, "mft_entry": entry, "mft_sequence": seq,
                          "values": _json(values) or {}, "key_time": kt, "mft_now_sequence": mseq,
                          "mft_path": mpath, "mft_deleted": mdel == "true"})
    return out


DEFENDER = "Microsoft-Windows-Windows Defender/Operational"


def _read_event_types(con, columns: set) -> dict:
    """Every event type in the event logs -- channel, provider, event ID -- with its count and first/last time."""
    out: dict[str, list] = defaultdict(list)
    when = ("coalesce(strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ'), timestamp)" if "timestamp_utc" in columns
            else "timestamp")
    provider = "json_extract_string(data['event'], '$.Event.System.Provider.\"#attributes\".Name')"
    for comp, channel, prov, at, n, first, last in con.execute(
            f"select computer_name, {_CHANNEL}, {provider}, artifact_type, count(*), min({when}), max({when}) "
            f"from records where artifact_type like 'evtx:event_id_%' group by all" " order by all").fetchall():
        eid = _int(at.rsplit("_", 1)[1])
        if eid is not None:
            out[comp].append({"channel": channel, "provider": prov, "event_id": eid, "count": n, "first": first, "last": last})
    return out


# The System log's start, stop and sleep events (provider, event ID), for the System page's start/stop history.
POWER_EVENTS = (
    ("Microsoft-Windows-Kernel-General", 12), ("Microsoft-Windows-Kernel-General", 13),
    ("Microsoft-Windows-Kernel-Boot", 27), ("User32", 1074),
    ("Microsoft-Windows-Kernel-Power", 41), ("EventLog", 6008),
    ("Microsoft-Windows-Kernel-Power", 42),
    ("Microsoft-Windows-Power-Troubleshooter", 1), ("EventLog", 6006),
)
POWER_EVENT_LIMIT = 20000  # per host, the newest


def _read_power_events(con, columns: set) -> dict:
    """Each host's POWER_EVENTS, oldest first (then by EventRecordID: a boot's events share a second), as time (UTC),
    provider, event_id, doc_id, data (EventData)."""
    out: dict[str, list] = defaultdict(list)
    if "timestamp_utc" not in columns:
        return out
    provider = "json_extract_string(data['event'], '$.Event.System.Provider.\"#attributes\".Name')"
    pairs = " or ".join(f"({provider} = '{p}' and artifact_type = 'evtx:event_id_{e}')" for p, e in POWER_EVENTS)
    rows = con.execute(
        f"select computer_name, t, prov, artifact_type, doc_id, ed from ("
        f"select computer_name, strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ') t, timestamp_utc, {provider} prov, "
        f"artifact_type, doc_id, json_extract(data['event'], '$.Event.EventData')::varchar ed, "
        f"try_cast(json_extract_string(data['event'], '$.Event.System.EventRecordID') as bigint) rid, "
        f"row_number() over (partition by computer_name order by timestamp_utc desc) n "
        f"from records where artifact_type like 'evtx:event_id_%' and {_CHANNEL} = 'System' and ({pairs})) "
        f"where n <= {POWER_EVENT_LIMIT} order by computer_name, timestamp_utc, rid nulls last, doc_id").fetchall()
    for comp, t, prov, at, doc, ed in rows:
        try:
            d = json.loads(ed) if ed else {}
        except ValueError:
            d = {}
        out[comp].append({"time": t, "provider": prov, "event_id": _int(at.rsplit("_", 1)[1]), "doc_id": doc,
                          "data": d if isinstance(d, dict) else {}})
    return out


# The AppX deployment log (the Software page's package deployments): an operation starts (603), is de-queued for a user
# (607), and finishes (400, 478 for a package in a bundle) or fails (401, 404 its error text); one ActivityID throughout.
APPX_CHANNEL = "Microsoft-Windows-AppXDeploymentServer/Operational"
APPX_EVENT_IDS = (400, 401, 404, 603, 607)
APPX_EVENT_LIMIT = 30000  # per host, the newest


def _read_appx_events(con, columns: set) -> dict:
    """{computer: [AppX deployment events, oldest first]}: time (UTC), event_id, doc_id, activity, user (the event's
    UserID), data (EventData)."""
    out: dict[str, list] = defaultdict(list)
    if "timestamp_utc" not in columns:
        return out
    ids = ", ".join(f"'evtx:event_id_{i}'" for i in APPX_EVENT_IDS)
    rows = con.execute(
        f"select computer_name, t, artifact_type, doc_id, act, uid, ed from ("
        f"select computer_name, strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%S.%gZ') t, timestamp_utc, artifact_type, doc_id, "
        f"json_extract_string(data['event'], '$.Event.System.Correlation.\"#attributes\".ActivityID') act, "
        f"json_extract_string(data['event'], '$.Event.System.Security.\"#attributes\".UserID') uid, "
        f"json_extract(data['event'], '$.Event.EventData')::varchar ed, "
        f"row_number() over (partition by computer_name order by timestamp_utc desc) n "
        f"from records where artifact_type in ({ids}) and {_CHANNEL} = '{APPX_CHANNEL}') "
        f"where n <= {APPX_EVENT_LIMIT} order by computer_name, timestamp_utc, doc_id").fetchall()
    for comp, t, at, doc, act, uid, ed in rows:
        try:
            d = json.loads(ed) if ed else {}
        except ValueError:
            d = {}
        out[comp].append({"time": t, "event_id": _int(at.rsplit("_", 1)[1]), "doc_id": doc, "activity": act,
                          "user": uid, "data": d if isinstance(d, dict) else {}})
    return out


# Volume shadow copies (the Volume shadow copies page). The store files: System Volume Information\{3808876b-...} is
# the catalog, {GUID}{3808876b-...} one shadow copy's diff area.
SHADOW_STORE = (r"(^|[/\\])system volume information[/\\]((\{[0-9a-f-]{36}\})?\{3808876b-c176-4e48-b7ae-04046e6cc752\}|"
                r"spp[/\\]onlinemetadatacache[/\\]\{[0-9a-f-]{36}\}_ondisksnapshotprop)$")
# Events by provider (every event ID), and any event whose EventData names a shadow copy or a VSS command.
SHADOW_PROVIDERS = ("VSS", "Volsnap", "volsnap", "Microsoft-Windows-Volsnap", "Microsoft-Windows-System-Restore", "SystemRestore",
                    "Microsoft-Windows-Backup", "Microsoft-Windows-VolumeSnapshot-Driver", "VSSAudit")
SHADOW_TEXT = (r"harddiskvolumeshadowcopy|vssadmin|diskshadow|shadowcopy|shadowstorage|win32_shadowcopy|wbadmin|vssown|"
               r"ntdsutil.{0,200}ifm|\\\\[?.]\\\\globalroot")
SHADOW_EVENT_LIMIT = 5000  # per host, the newest


def _read_shadow(con, columns: set) -> dict:
    """{computer: {"stores": [$MFT entries of shadow copy store files], "events": [VSS-related events, oldest first]}}."""
    out: dict = defaultdict(lambda: {"stores": [], "events": []})
    for comp, full, vol, entry, seq, deleted, size, si, fn, mod, fnmod in con.execute(
            f"select computer_name, json_extract_string(data['full_path'], '$'), json_extract_string(data['volume'], '$'), "
            f"try_cast({_s('entry_id')} as bigint), try_cast({_s('sequence')} as bigint), {_s('is_deleted')}, {_s('file_size')}, "
            f"{_s('si_created')}, {_s('fn_created')}, {_s('si_modified')}, {_s('fn_modified')} from records "
            f"where artifact_type = 'mft_entry' and (contains(json_extract_string(data['full_path'], '$'), '3808876b') "
            f"or contains(lower(json_extract_string(data['full_path'], '$')), 'ondisksnapshotprop')) "
            f"and regexp_matches(lower(json_extract_string(data['full_path'], '$')), ?) order by all", [SHADOW_STORE]).fetchall():
        out[comp]["stores"].append({"path": full or "", "volume": vol, "entry": entry, "sequence": seq, "deleted": deleted == "true",
                                    "size": _int(size), "created": si, "fn_created": fn, "modified": mod, "fn_modified": fnmod})
    if "timestamp_utc" not in columns:
        return out
    provider = "json_extract_string(data['event'], '$.Event.System.Provider.\"#attributes\".Name')"
    names = ", ".join(f"'{p}'" for p in SHADOW_PROVIDERS)
    ed = "json_extract(data['event'], '$.Event.EventData')::varchar"
    rows = con.execute(
        f"select computer_name, t, ch, prov, artifact_type, doc_id, ed from ("
        f"select computer_name, strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ') t, timestamp_utc, {_CHANNEL} ch, {provider} prov, "
        f"artifact_type, doc_id, {ed} ed, "
        f"try_cast(json_extract_string(data['event'], '$.Event.System.EventRecordID') as bigint) rid, "
        f"row_number() over (partition by computer_name order by timestamp_utc desc) n "
        f"from records where artifact_type like 'evtx:event_id_%' and ({provider} in ({names}) "
        f"or (artifact_type in ('evtx:event_id_4904', 'evtx:event_id_4905') and {_CHANNEL} = 'Security' "
        f"and {_DATA_FIELD.format('AuditSourceName')} = 'VSSAudit') "
        f"or (artifact_type = 'evtx:event_id_8222' and {_CHANNEL} = 'Security') "
        f"or (artifact_type in ('evtx:event_id_7036', 'evtx:event_id_7040') and {_CHANNEL} = 'System' "
        f"and lower({_DATA_FIELD.format('param1')}) in ('volume shadow copy', 'microsoft software shadow copy provider')) "
        f"or (artifact_type not in ('evtx:event_id_4799', 'evtx:event_id_4907', 'evtx:event_id_4670') and regexp_matches(lower({ed}), ?)))) "
        f"where n <= {SHADOW_EVENT_LIMIT} order by computer_name, timestamp_utc, rid nulls last, doc_id", [SHADOW_TEXT]).fetchall()
    for comp, t, ch, prov, at, doc, data in rows:
        try:
            d = json.loads(data) if data else {}
        except ValueError:
            d = {}
        out[comp]["events"].append({"time": t, "channel": ch, "provider": prov, "event_id": _int(at.rsplit("_", 1)[1]),
                                    "doc_id": doc, "data": d if isinstance(d, dict) else {}})
    return out


def _read_registry_refs(con, columns: set) -> dict:
    """Registry records per registry_ref entry name (normalize.py's tag), with
    their artifact types and first/last time, and how many registry records
    (those with a key_path) there are."""
    out: dict[str, dict] = {}
    if "registry_ref" not in columns:
        return out
    when = ("coalesce(strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ'), timestamp)" if "timestamp_utc" in columns
            else "timestamp")
    for comp, n, tagged in con.execute(
            "select computer_name, count(*), count(registry_ref) from records "
            "where data['key_path'] is not null group by all" " order by all").fetchall():
        out[comp] = {"registry_records": n, "tagged": tagged, "entries": []}
    for comp, name, n, types, first, last in con.execute(
            f"select computer_name, name, count(*), list(distinct artifact_type order by artifact_type), min({when}), max({when}) "
            "from (select *, unnest(from_json(registry_ref->'$.names', '[\"VARCHAR\"]')) as name "
            "from records where registry_ref is not null) group by computer_name, name").fetchall():
        out.setdefault(comp, {"registry_records": 0, "tagged": 0, "entries": []})["entries"].append(
            {"name": name, "count": n, "types": types, "first": first, "last": last})
    return out


def _read_highlights(con, columns: set) -> dict:
    """Service installs, log clears, Defender events and PowerShell 4104 script-block parts."""
    out: dict[str, dict] = defaultdict(lambda: defaultdict(list))
    when = ("coalesce(strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ'), timestamp)" if "timestamp_utc" in columns
            else "timestamp")
    ev = "json_extract(data['event'], '$.Event.EventData')"
    ud = "json_extract(data['event'], '$.Event.UserData')"
    level = "json_extract_string(data['event'], '$.Event.System.Level')"
    sid = "json_extract_string(data['event'], '$.Event.System.Security.\"#attributes\".UserID')"
    for comp, ts, at, channel, fields, userdata in con.execute(
            f"select computer_name, {when}, artifact_type, {_CHANNEL}, {ev}, {ud} from records where "
            f"(artifact_type in ('evtx:event_id_7045', 'evtx:event_id_104') and {_CHANNEL} = 'System') or "
            f"(artifact_type in ('evtx:event_id_4697', 'evtx:event_id_1102') and {_CHANNEL} = 'Security')").fetchall():
        eid = int(at.rsplit("_", 1)[1])
        f = _json(fields) if fields else {}
        u = _json(userdata) if userdata else {}
        f = f if isinstance(f, dict) else {}
        if eid in (7045, 4697):
            out[comp]["_service_installs"].append({
                "time": ts, "event_id": eid, "channel": channel, "name": f.get("ServiceName"),
                "image": f.get("ImagePath") or f.get("ServiceFileName"), "type": f.get("ServiceType"),
                "start": f.get("StartType") or _SERVICE_START.get(_int(f.get("ServiceStartType")) if str(f.get("ServiceStartType")).isdigit() else None,
                                                                  f.get("ServiceStartType")),
                "account": f.get("AccountName") or f.get("ServiceAccount"),
                "by": "\\".join(x for x in (f.get("SubjectDomainName"), f.get("SubjectUserName")) if x) or None})
        else:
            cleared = (u or {}).get("LogFileCleared") if isinstance(u, dict) else None
            cleared = cleared if isinstance(cleared, dict) else {}
            out[comp]["_log_clears"].append({
                "time": ts, "event_id": eid, "log": cleared.get("Channel") or channel,
                "by": "\\".join(x for x in (cleared.get("SubjectDomainName"), cleared.get("SubjectUserName")) if x) or None,
                "backup": cleared.get("BackupPath")})
    ids = ", ".join(f"'evtx:event_id_{i}'" for i in DEFENDER_EVENTS)
    for comp, ts, at, fields in con.execute(
            f"select computer_name, {when}, artifact_type, {ev} from records where artifact_type in ({ids}) "
            f"and {_CHANNEL} = '{DEFENDER}'").fetchall():
        f = _json(fields) if fields else {}
        out[comp]["_defender"].append({"time": ts, "event_id": int(at.rsplit("_", 1)[1]), "fields": f if isinstance(f, dict) else {}})
    for comp, ts, block, number, total, text, path, lvl, user in con.execute(
            f"select computer_name, {when}, json_extract_string({ev}, '$.ScriptBlockId'), json_extract_string({ev}, '$.MessageNumber'), "
            f"json_extract_string({ev}, '$.MessageTotal'), json_extract_string({ev}, '$.ScriptBlockText'), json_extract_string({ev}, '$.Path'), "
            f"{level}, {sid} from records where artifact_type = 'evtx:event_id_4104' "
            f"and {_CHANNEL} = 'Microsoft-Windows-PowerShell/Operational'").fetchall():
        out[comp]["_script_parts"].append({"time": ts, "block": block, "number": number, "total": total, "text": text,
                                           "path": path, "level": lvl, "user": user})
    return out


def _browser_name(source_path: Optional[str]) -> Optional[str]:
    sp = (source_path or "").lower()
    for key, name in (("\\brave", "Brave"), ("/brave", "Brave"), ("microsoft/edge", "Edge"), ("microsoft\\edge", "Edge"),
                      ("google/chrome", "Chrome"), ("google\\chrome", "Chrome"), ("opera", "Opera"), ("vivaldi", "Vivaldi")):
        if key in sp:
            return name
    return None


def _read_events(con, events: dict, runs: dict) -> None:
    """The EVENTS above, and per-task counts of Task Scheduler 200, from
    evtx records (`data.event` as evtx_parser.py writes it)."""
    wanted = sorted({f"evtx:event_id_{i}" for _, i in EVENTS})
    placeholders = ", ".join("?" for _ in wanted)
    pairs = " or ".join(f"({_CHANNEL} = ? and artifact_type = ?)" for _ in EVENTS)
    args = [x for (ch, i) in EVENTS for x in (ch, f"evtx:event_id_{i}")]
    has_doc = "doc_id" in {r[0] for r in con.execute("select column_name from (describe records)").fetchall()}
    rows = con.execute(
        f"select computer_name, timestamp, artifact_type, data['event'], {'doc_id' if has_doc else 'null'} from records "
        f"where artifact_type in ({placeholders}) and ({pairs}) "
        f"and (artifact_type not in ('evtx:event_id_4624', 'evtx:event_id_4625') "
        f"or {_DATA_FIELD.format('LogonType')} = '10') order by all", wanted + args).fetchall()
    for comp, ts, at, event, doc_id in rows:
        event = _json(event) or {}
        ev = event.get("Event") if isinstance(event, dict) else None
        if not isinstance(ev, dict):
            continue
        channel = (ev.get("System") or {}).get("Channel")
        eid = int(at.rsplit("_", 1)[1])
        section, name = EVENTS[(channel, eid)]
        fields = ev.get("EventData") if isinstance(ev.get("EventData"), dict) else {}
        user_data = ev.get("UserData") if isinstance(ev.get("UserData"), dict) else {}
        fields = {**fields, **(user_data.get("EventXML") or {})}
        fields.pop("#attributes", None)
        sec = ((ev.get("System") or {}).get("Security") or {}).get("#attributes") or {}
        events[comp].append({"section": section, "channel": channel, "event_id": eid, "name": name, "time": ts,
                             "computer": (ev.get("System") or {}).get("Computer"), "user_sid": sec.get("UserID"),
                             "fields": fields, "_doc": doc_id})
    ch, eid = TASK_RUN
    for comp, task, n, first, last in con.execute(
            f"select computer_name, {_DATA_FIELD.format('TaskName')}, count(*), min(timestamp), max(timestamp) "
            f"from records where artifact_type = ? and {_CHANNEL} = ? group by all" " order by all", [f"evtx:event_id_{eid}", ch]).fetchall():
        runs[comp].append({"task_path": task, "count": n, "first": first, "last": last})


FS_CHAIN_EDGE = 20  # USN changes listed per file: the first and the last this many


def _temp_table(con, name: str, columns: str, rows: list) -> None:
    con.execute(f"create or replace temp table {name} ({columns})")
    if rows:  # executemany refuses an empty list
        con.executemany(f"insert into {name} values ({', '.join('?' for _ in columns.split(','))})", rows)


def _read_file_history(con, comp: str, fallback: str, keys: set) -> dict:
    """{"files": {key: {"state", "files": [...]}}, "mft": entries, "hard_links": entries with one, "usn": {...}} for
    the Windows volume's $MFT paths in `keys`. A file is one $MFT entry number and sequence: the entries now at the
    path (full_path or one of its hard_links), and the files USN saw in the path's folder by that name (an earlier
    file there, deleted or renamed). A deleted entry's sequence is one more than its file's (NTFS raises it when the
    record is freed)."""
    host = "coalesce(computer_name, ?) = ?"
    system = "json_extract_string(data['volume'], '$') is null"
    mft_n, links_n = con.execute(f"select count(*), count(*) filter (where data['hard_links'] is not null) from records "
                                 f"where artifact_type = 'mft_entry' and {host} and {system}", [fallback, comp]).fetchone()
    n = f"try_cast({_s('usn')} as bigint)"
    first, last, usn_n = con.execute(f"select arg_min(timestamp, {n}), arg_max(timestamp, {n}), count(*) from records "
                                     f"where artifact_type = 'usnjrnl_record' and {host} and {system}", [fallback, comp]).fetchone()
    # records: each shown file's $MFT record as the parser wrote it (data), keyed "entry-sequence"
    out = {"files": {}, "records": {}, "mft": mft_n, "hard_links": links_n, "usn": {"count": usn_n, "first": first, "last": last}}
    if not mft_n or not keys:
        return out
    dirs = {k.rsplit("\\", 1)[0] for k in keys}
    _temp_table(con, "_fs_keys", "k varchar", [[k] for k in keys | dirs])
    mft_cols = (f"try_cast({_s('entry_id')} as bigint), try_cast({_s('sequence')} as bigint), {_s('is_deleted')}, "
                f"{_s('is_directory')}, {_s('fn_created')}")
    path = "lower(replace(json_extract_string(data['full_path'], '$'), '/', '\\'))"
    files: dict[tuple, dict] = {}  # (entry, sequence of its USN records) -> file
    at_key: dict[str, list] = defaultdict(list)
    parents: dict[tuple, str] = {}

    def mft_file(e, s, deleted, fn_c, p):
        return {"e": e, "s": s, "d": deleted == "true", "fn": fn_c, "p": p}

    mft = f"from records where artifact_type = 'mft_entry' and {host} and {system} and {MFT_FILE}"
    by_path = (f"select {path} k, data {mft} union all select lower(replace(l, '/', '\\')) k, data from "
               f"(select unnest(json_extract_string(data['hard_links'], '$[*]')) l, data {mft} and data['hard_links'] is not null)")
    records: dict[tuple, Any] = {}
    for k, e, s, deleted, isdir, fn_c, data in con.execute(
            f"select k, {mft_cols}, data from ({by_path}) where k in (select k from _fs_keys) order by 1, 2, 3",
            [fallback, comp, fallback, comp]).fetchall():
        if e is None or s is None:
            continue
        if isdir == "true":
            if k in dirs and deleted != "true":
                parents[(e, s)] = k
            continue
        if k in keys:
            ref = (e, s - 1 if deleted == "true" else s)
            files.setdefault(ref, {"m": mft_file(e, s, deleted, fn_c, None), "u": []})
            records.setdefault((e, s), data)
            if ref not in at_key[k]:
                at_key[k].append(ref)
    folder_refs: dict[str, list] = defaultdict(list)
    for ref, d in parents.items():
        folder_refs[d].append(ref)
    names = [[e, s, k.rsplit("\\", 1)[1]] for k in keys for e, s in folder_refs.get(k.rsplit("\\", 1)[0], [])]
    _temp_table(con, "_fs_parents", "e bigint, s bigint, name varchar", names)
    usn = (f"select try_cast({_s('mft_entry_number')} as bigint) e, try_cast({_s('mft_sequence_number')} as bigint) s, "
           f"try_cast({_s('parent_mft_entry_number')} as bigint) pe, try_cast({_s('parent_mft_sequence_number')} as bigint) ps, "
           f"{_s('filename')} f, {_s('reason')} r, timestamp t, {n} n "
           f"from records where artifact_type = 'usnjrnl_record' and {host} and {system}")
    # Files USN saw in a path's folder by its name; then every record of each file, whatever it was named.
    for e, s, pe, ps, name in con.execute(
            f"select distinct u.e, u.s, u.pe, u.ps, lower(u.f) from ({usn}) u semi join _fs_parents p "
            f"on u.pe = p.e and u.ps = p.s and lower(u.f) = p.name" " order by all", [fallback, comp]).fetchall():
        if e is None or s is None:
            continue
        files.setdefault((e, s), {"m": None, "u": []})
        key = parents[(pe, ps)] + "\\" + name
        if (e, s) not in at_key[key]:
            at_key[key].append((e, s))
    _temp_table(con, "_fs_refs", "e bigint, s bigint", [list(ref) for ref in files])
    for e, s, name, reason, ts, number in con.execute(
            f"select u.e, u.s, u.f, u.r, u.t, u.n from ({usn}) u semi join _fs_refs r on u.e = r.e and u.s = r.s order by u.n",
            [fallback, comp]).fetchall():
        files[(e, s)]["u"].append((ts, reason, name))
        files[(e, s)].setdefault("n", number)
    # Files USN saw at a path that the $MFT has elsewhere now (renamed or moved), deleted, or not at all (entry reused).
    lost = [[e, s] for (e, s), f in files.items() if f["m"] is None]
    if lost:
        _temp_table(con, "_fs_lost", "e bigint, s bigint", lost)
        for p, e, s, deleted, isdir, fn_c, data in con.execute(
                f"select json_extract_string(data['full_path'], '$'), {mft_cols}, data {mft} "
                f"and try_cast({_s('entry_id')} as bigint) in (select e from _fs_lost) order by 1, 2, 3", [fallback, comp]).fetchall():
            ref = (e, s - 1 if deleted == "true" else s)
            if ref in files and files[ref]["m"] is None:
                files[ref]["m"] = mft_file(e, s, deleted, fn_c, "\\" + (p or "").replace("/", "\\"))
                records.setdefault((e, s), data)
    for key, refs in at_key.items():
        shown = []
        for ref in refs:
            f = files[ref]
            changes = f["u"]
            names = list(dict.fromkeys(c[2] for c in changes if c[2]))
            created = next((c[0] for c in changes if "FILE_CREATE" in (c[1] or "")), None)
            removed = next((c[0] for c in reversed(changes) if "FILE_DELETE" in (c[1] or "")), None)
            listed = [c for c in changes if "CLOSE" in (c[1] or "") or "RENAME_OLD_NAME" in (c[1] or "")]
            u = {"n": len(changes), "first": changes[0][0], "last": changes[-1][0], "c": created, "x": removed,
                 "names": names, "omitted": max(0, len(listed) - 2 * FS_CHAIN_EDGE),
                 "chain": [list(c) for c in listed] if len(listed) <= 2 * FS_CHAIN_EDGE else  # None: where `omitted` were
                 [list(c) for c in listed[:FS_CHAIN_EDGE]] + [None] + [list(c) for c in listed[-FS_CHAIN_EDGE:]]} if changes else None
            m = f["m"]
            state = ("gone" if m is None else "deleted" if m["d"] else "present" if not m["p"] else "renamed")
            shown.append({"e": ref[0], "s": ref[1], "state": state, "m": m, "u": u, "_n": f.get("n", -1)})
        order = ("present", "renamed", "deleted", "gone")
        shown.sort(key=lambda x: (order.index(x["state"]), x.pop("_n")))
        out["files"][key] = {"state": shown[0]["state"], "files": shown}
        for x in shown:
            if x["m"]:
                rec = records.get((x["m"]["e"], x["m"]["s"])) or {}  # MAP(VARCHAR, JSON): each value is JSON text
                out["records"].setdefault(f"{x['m']['e']}-{x['m']['s']}", {k: _json(v) for k, v in rec.items()})
    return out
# The memory timeline slice: from MEMORY_BEFORE before the first process that stands out to MEMORY_AFTER after it;
# an extension written (created or modified) more than MEMORY_MASS times in it is one summary row; a file name written
# in MEMORY_NOTE_FOLDERS folders or more is listed (a ransom note); at most MEMORY_TIMELINE_LIMIT rows.
MEMORY_BEFORE, MEMORY_AFTER = timedelta(minutes=30), timedelta(minutes=90)
MEMORY_MASS = 500
MEMORY_NOTE_FOLDERS = 50
MEMORY_TIMELINE_LIMIT = 6000


def memory_window(procs: dict, system: dict) -> Optional[tuple]:
    """(start, end, basis) of the memory timeline slice, around the 30 minutes in which the most processes from a user
    or temp folder with a YARA match started (else processes that stand out, started 10 minutes or more after boot);
    not the first such process: ransomware's YARA rule also matches processes it injected into, started days before
    (OneDrive.exe on TESTPC05). Else the two hours before the capture."""
    boot = _dt(system.get("boot_time"))
    started = [p for p in procs.values() if _dt(p["created"])]
    cands = [p for p in started if "runs from a user or temp folder" in p["notes"] and any(n.startswith("YARA") for n in p["notes"])]
    basis = "processes from a user or temp folder with a YARA match"
    if not cands:
        cands = [p for p in started if p["notes"] and (boot is None or _dt(p["created"]) - boot >= timedelta(minutes=10))]
        basis = "processes that stand out, started after boot"
    if cands:
        times = sorted(((_dt(p["created"]), p) for p in cands), key=lambda x: x[0])
        burst = timedelta(minutes=30)
        best, n_best = None, 0
        for at, p in times:
            n = sum(1 for o, _ in times if at <= o < at + burst)
            if n > n_best:
                best, n_best = (at, p), n
        at, p = best
        return (at - MEMORY_BEFORE, at + MEMORY_AFTER,
                f"{n_best} {basis} started within 30 minutes, the first {p['name']} ({p['pid']}) at {p['created']}")
    capture = _dt(system.get("capture_time"))
    if capture:
        return capture - timedelta(hours=2), capture + timedelta(minutes=30), "the two hours before the capture (nothing stands out)"
    return None


def _read_memory_timeline(con, by_host: dict) -> dict:
    """{computer: {"_memory_timeline": slice, "_memory_amcache": [...]}}: the memory timeline around the incident
    (memory_window), read from DuckDB, never whole (443,000 entries on TESTPC05): thread starts counted per process,
    file reads left out, an extension written more than MEMORY_MASS times summarized; and the Amcache inventory
    updates MemProcFS put in its timeline."""
    out: dict = defaultdict(dict)
    iso = "%Y-%m-%dT%H:%M:%SZ"
    for comp, recs in by_host.items():
        if not recs.get("memory_process") and not recs.get("memory_system"):
            continue
        out[comp]["_memory_amcache"] = [
            {"time": ts, "text": text, "size": size} for ts, text, size in con.execute(
                f"select timestamp, {_s('text')}, {_s('data')} from records where computer_name = ? and "
                f"artifact_type = 'memory_timeline' and {_s('type')} = 'AMCA' order by timestamp desc", [comp]).fetchall()]
        window = memory_window(_memory_processes(recs), _first(recs, "memory_system"))
        if not window:
            continue
        start, end, basis = window[0].strftime(iso), window[1].strftime(iso), window[2]
        where = "computer_name = ? and artifact_type = 'memory_timeline' and timestamp between ? and ?"
        args = [comp, start, end]
        ext = f"lower(regexp_extract({_s('text')}, '\\.([A-Za-z0-9]{{1,8}})$', 1))"
        folder = f"regexp_replace({_s('text')}, '\\\\[^\\\\]*$', '')"
        writes = f"{_s('type')} = 'NTFS' and {_s('action')} in ('CRE', 'MOD')"
        mass = [{"extension": e, "count": n, "first": a, "last": b, "folders": f} for e, n, a, b, f in con.execute(
            f"select {ext} e, count(*), min(timestamp), max(timestamp), count(distinct {folder}) "
            f"from records where {where} and {writes} group by e having e <> '' and count(*) > ? order by 2 desc",
            args + [MEMORY_MASS]).fetchall()]
        notes = [{"name": n, "folders": f, "count": c, "first": a, "last": b, "sample": x} for n, f, c, a, b, x in con.execute(
            f"select lower(regexp_extract({_s('text')}, '[^\\\\]+$')) n, count(distinct {folder}) f, count(*), min(timestamp), "
            f"max(timestamp), any_value({_s('text')}) from records where {where} and {writes} group by n "
            f"having count(distinct {folder}) >= ? order by 2 desc", args + [MEMORY_NOTE_FOLDERS]).fetchall()]
        threads = [{"pid": _int(pid), "count": n, "first": a, "last": b} for pid, n, a, b in con.execute(
            f"select {_s('pid')}, count(*), min(timestamp), max(timestamp) from records where {where} and {_s('type')} = 'THREAD' "
            f"and {_s('action')} = 'CRE' group by 1 order by 2 desc", args).fetchall()]
        skip = [m["extension"] for m in mass]
        rows, total = [], 0
        cur = con.execute(
            f"select timestamp, timestamp_desc, {_s('type')}, {_s('action')}, {_s('pid')}, {_s('text')}, {_s('event_id')}, "
            f"{_s('file_size')}, {ext} from records where {where} and {_s('type')} <> 'THREAD' "
            f"and not ({_s('type')} = 'NTFS' and {_s('action')} = 'RD') order by timestamp", args)
        for ts, desc, typ, action, pid, text, eid, size, e in cur.fetchall():
            if typ == "NTFS" and e in skip:
                continue
            total += 1
            if len(rows) < MEMORY_TIMELINE_LIMIT:
                rows.append({"time": ts, "time_desc": desc, "type": typ, "action": action, "pid": _int(pid), "text": text,
                             "event_id": _int(eid), "size": _int(size)})
        reads = con.execute(f"select count(*) from records where {where} and {_s('type')} = 'NTFS' and {_s('action')} = 'RD'",
                            args).fetchone()[0]
        out[comp]["_memory_timeline"] = {"start": start, "end": end, "basis": basis, "rows": rows, "total": total,
                                         "mass": mass, "notes": notes, "threads": threads, "reads_left_out": reads}
    return out


__all__ = [
    'ARTIFACT_PREFIXES',
    'ARTIFACT_TYPES',
    'DEFENDER',
    'EVENTS',
    'FS_CHAIN_EDGE',
    'MEMORY_AFTER',
    'MEMORY_BEFORE',
    'MEMORY_MASS',
    'MEMORY_NOTE_FOLDERS',
    'MEMORY_TIMELINE_LIMIT',
    'MFT_FILE',
    'PROGRAMDATA_OPEN',
    'PROGRAMDATA_PROTECTED',
    'ROOT_DEFAULT',
    'ROOT_FILES',
    'SESSION_LOGON_TYPES',
    'SESSION_PROCESS_ONLY_TYPES',
    'SYSTEM_LOGON_IDS',
    'TASK_CHANNEL',
    'TASK_RUN',
    'WEB_LOG_NAME',
    'WEB_PIVOT_LIMIT',
    'WEB_REQUEST_LIMIT',
    'WRITABLE_WINDOWS_DIRS',
    '_CHANNEL',
    '_DATA_FIELD',
    '_browser_name',
    '_event_id',
    '_flagged_web_files',
    '_j',
    '_read_amcache_orphans',
    '_read_sources',
    '_read_bulk',
    '_read_detections',
    '_read_event_types',
    '_read_events',
    '_read_file_history',
    '_read_highlights',
    '_read_memory_timeline',
    '_read_power_events',
    '_read_shadow',
    '_read_appx_events',
    '_read_registry_refs',
    '_read_sessions',
    '_read_store_copies',
    '_read_web',
    '_read_web_logs',
    '_read_writable',
    '_s',
    '_temp_table',
    '_web_roots',
    '_writable_place',
    'memory_window',
    'read_database',
]
