"""The network-log pages: what th_log_load.py loaded (parser netlog) into the Network pseudo host or a host's own
Logs/, summed up with SQL -- log sources, connections (who talked to whom, how often, how many bytes), denied traffic,
the largest transfers, possible scanning, beaconing (beacons.py), web requests (domains, tools' user agents) and users
and VPN sessions.

The standard fields are the ECS columns normalize copied from data.ecs (source, destination, user, url, rule,
event); the device, transport, total bytes, user agent and VPN address are read from data.ecs itself.
"""
from __future__ import annotations


from typing import Optional

from . import beacons as _beacons

TOP = 500
WHEN = "strftime(timestamp_utc, '%Y-%m-%dT%H:%M:%SZ')"
DENY = "(deny|denied|drop|dropped|block|blocked|reject|rejected|tcp_denied)"
TOOLS = r"(curl|wget|python|go-http-client|libwww|sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|ffuf|nuclei|" \
        r"wpscan|feroxbuster|httpx|powershell|winhttp|java/|okhttp|axios|scrapy|bitsadmin|certutil)"


def _e(field: str) -> str:
    """A standard field from data.ecs (its keys hold dots)."""
    return f"json_extract_string(data['ecs'], '$.\"{field}\"')"


SRC, DST, DPORT = "(ecs_source->>'ip')", "(ecs_destination->>'ip')", "(ecs_destination->>'port')"
BYTES = (f"coalesce(try_cast(ecs_source->>'bytes' as bigint), 0) + coalesce(try_cast(ecs_destination->>'bytes' as bigint), 0) "
         f"+ coalesce(try_cast({_e('network.bytes')} as bigint), 0)")
ACTION = "lower(coalesce(ecs_event->>'action', '') || ' ' || coalesce(ecs_rule->>'name', ''))"
DEVICE = f"coalesce({_e('observer.hostname')}, json_extract_string(data['syslog.host'], '$'))"
# th_log_load.py --connections summary: one netlog:connection_summary per source, destination, port and hour stands
# for data.count connections (its bytes in network.bytes), with each one's time and size in data.times and data.sizes
SUMMARY = "netlog:connection_summary"
N = "coalesce(try_cast(json_extract_string(data['count'], '$') as bigint), 1)"


def _rows(con, sql: str, params) -> list[dict]:
    cur = con.execute(sql, params)
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def read_netlogs(con) -> dict:
    """{computer: {...}} for every host with network-log records."""
    out = {}
    for (comp,) in con.execute("select distinct computer_name from records where parser = 'netlog'").fetchall():
        out[comp] = _read_one(con, comp)
    return out


def _read_one(con, comp: str) -> dict:
    p = [comp]
    base = "from records where computer_name = ? and parser = 'netlog'"
    h: dict = {}
    h["sources"] = _rows(con, f"select json_extract_string(data['log_source'], '$') as source, count(*) as records, "
                              f"min({WHEN}) as first, max({WHEN}) as last, count(*) filter (where timestamp_utc is null) as no_time, "
                              f"list(distinct {DEVICE}) filter (where {DEVICE} is not null) as devices, "
                              f"list(distinct artifact_type) as kinds, min(source_path) as file {base} group by 1 order by 2 desc", p)
    for s in h["sources"]:
        s["devices"] = sorted(s["devices"] or [])[:20]
    tot = con.execute(f"select count(*), min({WHEN}), max({WHEN}), count(distinct {DEVICE}) {base}", p).fetchone()
    h["total"], h["first"], h["last"], h["devices"] = tot
    kinds = dict(con.execute(f"select artifact_type, count(*) {base} group by 1", p).fetchall())
    h["kinds"] = kinds
    conn = f"{base} and artifact_type in ('netlog:connection', 'netlog:vpn', '{SUMMARY}') and {SRC} is not null"
    last = f"coalesce(json_extract_string(data['last'], '$'), {WHEN})"   # a summary's last connection
    h["connections"] = _rows(con, f"select {SRC} as src, {DST} as dst, {DPORT} as port, lower({_e('network.transport')}) as transport, "
                                  f"sum({N}) as count, sum({BYTES}) as bytes, count(*) filter (where regexp_matches({ACTION}, '{DENY}')) as denied, "
                                  f"min({WHEN}) as first, max({last}) as last {conn} group by all order by count desc limit {TOP}", p)
    h["connections_total"] = con.execute(f"select coalesce(sum({N}), 0) {conn}", p).fetchone()[0]
    h["summaries"] = con.execute(f"select count(*) {base} and artifact_type = '{SUMMARY}'", p).fetchone()[0]
    h["denied"] = _rows(con, f"select {SRC} as src, {DST} as dst, {DPORT} as port, lower({_e('network.transport')}) as transport, "
                             f"any_value(coalesce(ecs_event->>'action', ecs_rule->>'name')) as action, count(*) as count, "
                             f"min({WHEN}) as first, max({WHEN}) as last {conn} and regexp_matches({ACTION}, '{DENY}') "
                             f"group by 1, 2, 3, 4 order by count desc limit {TOP}", p)
    h["denied_total"] = sum(r["count"] for r in h["denied"])
    h["scanning"] = _rows(con, f"select {SRC} as src, count(distinct {DST}) as hosts, count(distinct {DPORT}) as ports, sum({N}) as count, "
                               f"count(*) filter (where regexp_matches({ACTION}, '{DENY}')) as denied, min({WHEN}) as first, max({last}) as last "
                               f"{conn} group by 1 having count(distinct {DPORT}) >= 10 or count(distinct {DST}) >= 25 "
                               f"order by ports desc, hosts desc limit 100", p)
    # beaconing: connections (source -> destination and port) and web requests (source -> the URL's host)
    url_host = "regexp_extract(ecs_url->>'original', '^[a-z]+://([^/:?#]+)', 1)"
    h["beacons"] = _beacons.find(con, f"{base} and artifact_type in ('netlog:connection', 'netlog:vpn', 'netlog:web_request', "
                                      f"'{SUMMARY}')", p, SRC, f"coalesce({DST}, nullif({url_host}, ''))", DPORT, BYTES, WHEN)
    h["transfers"] = _rows(con, f"select {WHEN} as time, {BYTES} as bytes, {SRC} as src, coalesce({DST}, ecs_url->>'original') as dst, "
                                f"artifact_type as kind, message, doc_id as _doc {base} and {BYTES} > 0 order by bytes desc limit 200", p)
    web = f"{base} and artifact_type = 'netlog:web_request'"
    host = "regexp_extract(ecs_url->>'original', '^[a-z]+://([^/:?#]+)', 1)"
    h["web_total"] = con.execute(f"select count(*) {web}", p).fetchone()[0]
    h["web_domains"] = _rows(con, f"select coalesce(nullif({host}, ''), '(relative URL)') as domain, count(*) as count, "
                                  f"count(distinct {SRC}) as clients, sum({BYTES}) as bytes, min({WHEN}) as first, max({WHEN}) as last "
                                  f"{web} group by 1 order by count desc limit {TOP}", p)
    h["web_tools"] = _rows(con, f"select {_e('user_agent.original')} as user_agent, count(*) as count, list(distinct {SRC})[:10] as clients, "
                                f"min({WHEN}) as first, max({WHEN}) as last {web} and regexp_matches(lower({_e('user_agent.original')}), "
                                f"'{TOOLS}') group by 1 order by count desc limit 200", p)
    h["web_status"] = dict(con.execute(f"select coalesce({_e('http.response.status_code')}, '?'), count(*) {web} group by 1 order by 2 desc", p).fetchall())
    h["users"] = _rows(con, f"select ecs_user->>'name' as user, coalesce({SRC}, {_e('vpn.remote_ip')}) as src, count(*) as count, "
                            f"list(distinct artifact_type) as kinds, min({WHEN}) as first, max({WHEN}) as last {base} and "
                            f"(ecs_user->>'name') is not null group by 1, 2 order by count desc limit {TOP}", p)
    h["vpn"] = _rows(con, f"select {WHEN} as time, ecs_user->>'name' as user, coalesce({_e('vpn.remote_ip')}, {SRC}) as remote, "
                          f"{_e('vpn.assigned_ip')} as assigned, coalesce(ecs_event->>'action', '') as action, message, doc_id as _doc "
                          f"{base} and artifact_type = 'netlog:vpn' order by timestamp_utc limit 2000", p)
    for r in h["users"] + h["sources"]:
        r["kinds"] = sorted(r.get("kinds") or [])
    for r in h["web_tools"]:
        r["clients"] = [c for c in (r["clients"] or []) if c]
    return h


def netlogs_section(recs: dict) -> Optional[dict]:
    return recs.get("_netlogs")


__all__ = ["read_netlogs", "netlogs_section"]

