"""Lateral movement across the case (the summary's "Lateral movement" page): who reached which host, how and when, from
every host's event logs, joined across the case as the RDP map is (rdp_map.Nodes names each address the same way).

Each host's part (read_lateral, a few grouped rows per method; machine accounts and ANONYMOUS LOGON left out):
- network logon (inbound): Security 4624 of logon type 3 (network) or 8 (network, clear text), by source address,
  workstation name, account, authentication package. A logon with neither a source address nor a workstation name
  other than the host's own is left out (the host itself).
- explicit credentials (outbound): 4648 to another server (TargetServerName not localhost or the host itself), by
  account, the credentials used, the server and the program.
- admin share (inbound): 5140 for an administrative share (ADMIN$, C$, D$, ...; IPC$ left out: every named pipe
  goes through it), by source address, account and share.
- service, task, process in a network logon (inbound): 4697, 4698 or 4688 whose SubjectLogonId is the TargetLogonId
  of a type 3 logon from another address on the same host: what that remote session ran (PsExec, smbexec, Impacket
  and remote management all install services or start processes so). Checked on a real case: smbexec's BTOBTO
  services and F-Response's agent, each tied to the address and account of its logon.
- service ticket (a domain controller's view): 4769, success, for a computer account's service (NAME$), requested by
  a user account (not a machine account) from an address: that address reaching that computer, even one that wasn't
  imaged. Tickets for the domain controller's own name are left out (every logon asks for them).
- RDP: the RDP page's rows (rdp_section), joined in by lateral_map rather than read again.

Not read: WinRM's own events (its client event names no address on these logs, its server event 91 no user; a WinRM
session is a type 3 logon, so it is here as one) and DCOM/WMI's (likewise).
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime
from typing import Optional

from .rdp_map import Nodes, _ip, _name_of, _norm

ROW_LIMIT = 2000      # grouped rows per method per host
DETAIL_LIMIT = 5      # distinct details kept per edge and recorder
REC_LIMIT = 10
_NOT_USER = "('', '-', 'ANONYMOUS LOGON')"


def _e(key: str) -> str:
    return f"json_extract_string(data['event'], '$.Event.EventData.{key}')"


def _sec(eid: int) -> str:
    return (f"artifact_type = 'evtx:event_id_{eid}' "
            "and json_extract_string(data['event'], '$.Event.System.Channel') = 'Security'")


# Each method: (name, direction, SQL). Every query selects host, src_addr, src_name, dst_name, account, count, first,
# last, detail, first doc_id, last doc_id. direction: "in" (src -> the host), "out" (the host -> dst), "via" (a DC's
# record of src -> dst).
_LOGONS = f"""
    select computer_name as host, timestamp_utc as time, doc_id, {_e('TargetUserName')} as account,
        {_e('LogonType')} as logon_type, nullif({_e('IpAddress')}, '-') as addr, nullif({_e('WorkstationName')}, '-') as ws,
        {_e('AuthenticationPackageName')} as package, {_e('TargetLogonId')} as logon_id
    from records where {_sec(4624)} and {_e('LogonType')} in ('3', '8')
        and not ends_with({_e('TargetUserName')}, '$') and {_e('TargetUserName')} not in {_NOT_USER}"""

_QUERIES = [
    ("network logon", "in", f"""
        with l as ({_LOGONS})
        select host, addr, ws, null, account, count(*), min(time), max(time),
            coalesce(package, '?') || ', type ' || logon_type, arg_min(doc_id, time), arg_max(doc_id, time)
        from l where (addr is not null and addr not in ('::1', '127.0.0.1'))
            or (addr is null and ws is not null and lower(ws) <> lower(host))
        group by host, addr, ws, account, package, logon_type order by host, min(time)"""),
    ("explicit credentials", "out", f"""
        select computer_name, null, null, {_e('TargetServerName')}, {_e('SubjectUserName')} || ' as ' || {_e('TargetUserName')},
            count(*), min(timestamp_utc), max(timestamp_utc), {_e('ProcessName')},
            arg_min(doc_id, timestamp_utc), arg_max(doc_id, timestamp_utc)
        from records where {_sec(4648)} and not ends_with({_e('TargetUserName')}, '$')
            and lower(coalesce({_e('TargetServerName')}, 'localhost')) not in ('localhost', '-', '')
            and lower(split_part({_e('TargetServerName')}, '.', 1)) <> lower(computer_name)
        group by all order by 1, min(timestamp_utc)"""),
    ("admin share", "in", f"""
        select computer_name, nullif({_e('IpAddress')}, '-'), null, null, {_e('SubjectUserName')}, count(*),
            min(timestamp_utc), max(timestamp_utc), {_e('ShareName')},
            arg_min(doc_id, timestamp_utc), arg_max(doc_id, timestamp_utc)
        from records where {_sec(5140)} and not ends_with({_e('SubjectUserName')}, '$')
            and {_e('SubjectUserName')} not in {_NOT_USER}
            and regexp_matches(upper({_e('ShareName')}), '\\\\(ADMIN|[A-Z])\\$$')
        group by all order by 1, min(timestamp_utc)"""),
    ("run in a network logon", "in", f"""
        with l as ({_LOGONS} and {_e('LogonType')} = '3'),
        x as (
            select computer_name as host, timestamp_utc as time, doc_id, {_e('SubjectLogonId')} as logon_id,
                case artifact_type when 'evtx:event_id_4697' then 'service' when 'evtx:event_id_4698' then 'task'
                    else 'process' end as kind,
                coalesce({_e('ServiceName')}, {_e('TaskName')}, {_e('NewProcessName')}) as name,
                coalesce({_e('ServiceFileName')}, {_e('CommandLine')}) as command
            from records where ({_sec(4697)}) or ({_sec(4698)}) or ({_sec(4688)}))
        select x.host, l.addr, l.ws, null, l.account, count(*), min(x.time), max(x.time),
            -- one line per program: a service's command differs every time with smbexec (its output file)
            x.kind || ' ' || x.name || coalesce(': ' || regexp_replace(arg_min(x.command, x.time), '\\s+', ' ', 'g'), ''),
            arg_min(x.doc_id, x.time), arg_max(x.doc_id, x.time)
        from x join l on x.host = l.host and x.logon_id = l.logon_id and l.time <= x.time
        where l.addr is not null and l.addr not in ('::1', '127.0.0.1')
        group by x.host, l.addr, l.ws, l.account, x.kind, x.name order by 1, min(x.time)"""),
    ("service ticket", "via", f"""
        select computer_name, nullif(regexp_replace(coalesce({_e('IpAddress')}, ''), '^::ffff:', ''), ''), null,
            regexp_replace({_e('ServiceName')}, '\\$$', ''), regexp_replace({_e('TargetUserName')}, '@.*$', ''),
            count(*), min(timestamp_utc), max(timestamp_utc), null,
            arg_min(doc_id, timestamp_utc), arg_max(doc_id, timestamp_utc)
        from records where {_sec(4769)} and lower({_e('Status')}) = '0x0' and ends_with({_e('ServiceName')}, '$')
            and not ends_with(regexp_replace({_e('TargetUserName')}, '@.*$', ''), '$')
            and lower(regexp_replace({_e('ServiceName')}, '\\$$', '')) <> lower(computer_name)
        group by all order by 1, min(timestamp_utc)"""),
]


def read_lateral(con) -> dict:
    """{computer: {"rows": [...], "truncated": {method: rows left out}}} from a host's DuckDB file."""
    out: dict = {}
    for method, direction, sql in _QUERIES:
        per_host: Counter = Counter()
        for host, addr, ws, dst, account, n, first, last, detail, d1, d2 in con.execute(sql).fetchall():
            part = out.setdefault(host, {"rows": [], "truncated": {}})
            per_host[host] += 1
            if per_host[host] > ROW_LIMIT:
                part["truncated"][method] = part["truncated"].get(method, 0) + 1
                continue
            part["rows"].append({"method": method, "direction": direction, "src_addr": addr, "src_name": ws,
                                 "dst_name": dst, "account": account, "count": n, "first": first, "last": last,
                                 "detail": detail, "_rec": [d for d in dict.fromkeys((d1, d2)) if d]})
    return out


def lateral_section(recs: dict) -> Optional[dict]:
    d = recs.get("_lateral")
    if not d:
        return None
    for r in d["rows"]:
        for k in ("first", "last"):
            if isinstance(r[k], datetime):
                r[k] = r[k].strftime("%Y-%m-%dT%H:%M:%SZ")
    return d


def _endpoint(nodes: Nodes, addr, name, recorder: str) -> str:
    """An address, else a name; an address with a name another host's logons saw is named after it (Nodes)."""
    if addr and _ip(_norm(addr)) is not None:
        return nodes.resolve(addr, recorder)
    if name:
        return nodes.resolve(name, recorder)
    return nodes.resolve(addr or "", recorder)


def lateral_map(hosts: list[dict]) -> dict:
    """{"nodes": [...], "edges": [...], "skipped": {...}}: an edge is {"from", "to", "method", "parts": {recording
    host: {count, accounts, first, last, details, _rec}}}. Methods: each lateral_section row's, and RDP from rdp."""
    extra: dict[str, Counter] = {}
    for h in hosts:   # a network logon's workstation name with its address names that address (not the host's own)
        for r in (h.get("lateral") or {}).get("rows", []):
            ip = _ip(_norm(r.get("src_addr")))
            name = _name_of(r.get("src_name"))
            if r["method"] == "network logon" and ip is not None and name and name.lower() != h["name"].lower():
                extra.setdefault(str(ip), Counter())[name] += r["count"]
    nodes = Nodes(hosts, extra)
    edges: dict[tuple, dict] = {}
    skipped: Counter = Counter()

    def add(src: str, dst: str, method: str, recorder: str, count: int, account, first, last, detail, recs) -> None:
        if src in ("local", "self") and dst in ("local", "self") or src == dst:
            skipped["local"] += 1
            return
        if "local" in (src, dst):
            skipped["local"] += 1
            return
        e = edges.setdefault((src, dst, method), {"from": src, "to": dst, "method": method, "parts": {}})
        p = e["parts"].setdefault(recorder, {"count": 0, "accounts": [], "first": None, "last": None, "details": [],
                                             "_rec": []})
        p["count"] += count
        a = str(account or "").strip()
        if a and a.lower() not in (x.lower() for x in p["accounts"]):
            p["accounts"].append(a)
        if first and (p["first"] is None or first < p["first"]):
            p["first"] = first
        if last and (p["last"] is None or last > p["last"]):
            p["last"] = last
        if detail and detail not in p["details"] and len(p["details"]) < DETAIL_LIMIT:
            p["details"].append(detail)
        p["_rec"].extend((first or "", d) for d in recs)

    for h in hosts:
        me = "host:" + h["name"]
        for r in (h.get("lateral") or {}).get("rows", []):
            if r["direction"] == "in":
                src, dst = _endpoint(nodes, r["src_addr"], r["src_name"], h["name"]), me
            elif r["direction"] == "out":
                src, dst = me, _endpoint(nodes, None, r["dst_name"], h["name"])
            else:   # a DC's record of a client reaching a computer
                src = _endpoint(nodes, r["src_addr"], r["src_name"], h["name"])
                src = me if src == "self" else src
                dst = _endpoint(nodes, None, r["dst_name"], h["name"])
                dst = me if dst == "self" else dst
            src, dst = (me if src == "self" else src), (me if dst == "self" else dst)
            add(src, dst, r["method"], h["name"], r["count"], r["account"], r["first"], r["last"], r.get("detail"),
                r.get("_rec") or [])
        for r in (h.get("rdp") or {}).get("events", []):
            if r.get("local"):
                continue
            other = nodes.resolve(r.get("address"), h["name"])
            if other in ("local", "self"):
                skipped["local"] += 1
                continue
            src, dst = (other, me) if r.get("direction") == "inbound" else (me, other)
            add(src, dst, "RDP", h["name"], 1, r.get("user"), r.get("time"), r.get("time"),
                f"event {r.get('event_id')}", r.get("_rec") or [])
    for e in edges.values():
        for p in e["parts"].values():
            p["_rec"] = [d for _, d in sorted(p["_rec"])[:REC_LIMIT]]
    used = {e["from"] for e in edges.values()} | {e["to"] for e in edges.values()}
    return {"nodes": [n for k, n in sorted(nodes.nodes.items()) if k in used],
            "edges": sorted(edges.values(), key=lambda e: (e["from"], e["to"], e["method"])), "skipped": dict(skipped)}


__all__ = ["lateral_map", "lateral_section", "read_lateral"]
