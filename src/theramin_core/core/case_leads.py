#!/usr/bin/env python3
"""
case_leads.py
=============
Leads and their windows, for Ask AI (the lead_window tool) and the playbook's leads mode (th_case_playbook.py
--leads).

A lead is a host's alerts close in time: every Hayabusa or THOR match of level high or critical, the medium rules
that are rare on the host (RARE matches or fewer there), and the events the event reference (windows_event_
reference.json: the dfir-scripts site, windows-forensic-reference.com) rates "Very Low" noise when rare on the host
(an AV turned off, a task deleted, a BITS notification command: Hayabusa has no rule above informational for some),
grouped so that a gap of over GAP minutes starts a new lead. Each lead gets a score worked out from its records, with the reasons for it: no model decides how much a lead
matters. On a 9B model, asked for a verdict, the same lead came back benign on one run and suspicious on the next,
and verdicts followed the alerts' names more than the records.

A window's digest is what happened on one host in a time window, reduced so a small model can read it and an
analyst can skim it (a busy hour on a domain controller: some 60,000 records, here about 100 lines):

- event logs: Hayabusa's matches (it runs its informational rules too, so its matches are the events worth reading),
  with the event's fields, one line per event however many rules matched it; and events read whole, which no rule
  above informational covers (EVENTS: service and task installs, account changes, log clears, processes, script
  blocks, RDP in and out, share access; and the reference's "Very Low" and "Low" noise events). Each event line
  names the event as the reference does ("System 7045: New Service Installed"), so the model reads what it means.
- execution, persistence, logons, browser history and what users opened: every record, one line per message shape
  (digits and hex masked)
- $MFT and USN: only files with an executable, script or archive extension, or in a user's Desktop, Downloads or
  Documents, one line per file name
- left out: other event log records, registry key writes, software inventory, system settings (search finds them)

Over max_chars, the most routine lines go first (Windows' own folders, the Recent folder's links, cookies), then the
least telling kinds; the last line says what was left out. A line that matches a known pattern (reference/
known_patterns.toml: an installer's temporary uninstaller, a troubleshooting pack, the devices of an RDP session, a
domain controller's promotion, a forensic tool's driver) ends with "(known: ...)", for the model and the analyst.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import tomllib
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

REFERENCE = Path(__file__).resolve().parent / "reference"
RARE, GAP = 20, timedelta(minutes=30)          # a medium rule with at most RARE matches on the host; a new lead
BEFORE, AFTER = timedelta(minutes=15), timedelta(minutes=30)   # a lead's window around its alerts
MAX_WINDOW = timedelta(hours=6)
MAX_CHARS = 16000      # a digest: about 5,000 tokens, which leaves room in a 32K context for the tools' other results
LINE_CHARS = 180

_MASK = r"'[0-9a-fA-F]{8,}|[0-9]+', '#', 'g'"
SKIP = ["registry", "software", "system_config", "classes", "pdb_symbol", "registry_replay", "group_policy",
        "usrclass", "thirdparty", "other"]
DROP_TYPES = ["webcache:container", "webcache:containers"]   # each visit is in several containers: one line per URL
EVENTS = ["evtx:event_id_" + str(i) for i in (7045, 4697, 4698, 4702, 4720, 4722, 4724, 4728, 4732, 4738, 4756,
                                             1102, 104, 4688, 4104, 1149, 1024, 5140)]
EXT = r"\.(exe|dll|sys|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|scr|msi|lnk|zip|7z|rar|iso|img|cab)$"
USERDIR = r"users[\\/][^\\/]+[\\/](desktop|downloads|documents)[\\/]"

_EVENTS_FILE = REFERENCE / "windows_event_reference.json"


@lru_cache(maxsize=1)
def reference_events() -> dict[str, dict]:
    """{"<channel>|<event id>": {name, noise}} from the event reference: the first reference's name, and the lowest
    noise any reference gives it ("Very Low", "Low", ..., or "")."""
    order = ["Very Low", "Low", "Medium", "High", "Very High"]
    out: dict[str, dict] = {}
    try:
        events = json.loads(_EVENTS_FILE.read_text(encoding="utf-8")).get("events") or []
    except (OSError, ValueError):
        return {}
    for e in events:
        refs = e.get("references") or []
        if not refs:
            continue
        # each reference's rating: the longest one its noise text starts with ("Very Low ..." is Very Low, not Low)
        noises = [max((o for o in order if (r.get("noise") or "").startswith(o)), key=len, default="") for r in refs]
        noises = [n for n in noises if n]
        out[f"{e.get('channel')}|{e.get('event_id')}"] = {
            # the Security events' page gives a description (Microsoft's wording) where the others give a name
            "name": refs[0].get("name") or refs[0].get("description") or "",
            "noise": min(noises, key=order.index) if noises else ""}
    return out


def _reference_keys(*noise: str) -> tuple[list[str], list[str]]:
    """(the artifact types, the "<channel>|<id>" keys) of the reference's events of these noise ratings."""
    keys = sorted(k for k, v in reference_events().items() if v["noise"] in noise)
    return sorted({"evtx:event_id_" + k.rsplit("|", 1)[1] for k in keys}), keys


def event_name(channel: str, event_id: str) -> str:
    return (reference_events().get(f"{channel}|{event_id}") or {}).get("name", "")


_DIGEST_SQL = f"""
with w as materialized (
  select doc_id, timestamp_utc as t, artifact_type, fam, "user" as u,
         case when parser = 'hayabusa'
              then json_extract_string(data['RuleTitle'], '$') || ' (' || json_extract_string(data['Channel'], '$')
                   || ' ' || json_extract_string(data['EventID'], '$') || '): '
                   || coalesce(json_extract_string(data['AllFieldInfo'], '$'), '')
              when fam = 'evtx'
              then 'EVTX ' || coalesce(json_extract_string(data['event'], '$.Event.System.Channel'), '') || ' '
                   || cast(data['event_id'] as varchar) || ': '
                   || coalesce(json_extract(data['event'], '$.Event.EventData')::varchar,
                               json_extract(data['event'], '$.Event.UserData')::varchar, '')
              else coalesce(message, source_path, '') end as msg
  from (select *, split_part(artifact_type, ':', 1) as fam from records
        where coalesce(computer_name, $fb) = $host and timestamp_utc between $s and $e
          and (split_part(artifact_type, ':', 1) <> 'evtx' or list_contains($events, artifact_type)
               or (list_contains($ref_types, artifact_type)
                   and list_contains($ref_keys, json_extract_string(data['event'], '$.Event.System.Channel') || '|'
                                                || cast(data['event_id'] as varchar)))))
), keep as (
  select *, case when artifact_type in ('mft_entry', 'usnjrnl_record')
                 then regexp_extract(lower(msg), '[^\\\\/]+$')
                 else regexp_replace(left(msg, 300), {_MASK}) end as grp
  from w where not list_contains($skip, fam) and not list_contains($drop, artifact_type)
    and (artifact_type not in ('mft_entry', 'usnjrnl_record')
         or regexp_matches(lower(msg), $ext) or regexp_matches(lower(msg), $userdir))
)
select artifact_type, fam, grp, count(*) as n, min(t) as first, max(t) as last, arg_min(doc_id, t) as doc_id,
       arg_min(msg, t) as sample, arg_min(u, t) as u
from keep group by all order by first, artifact_type, grp
"""

_ALERTS_SQL = """
with a as (
  select lower(json_extract_string(data['Level'], '$')) as lvl, json_extract_string(data['RuleTitle'], '$') as rule,
         timestamp_utc as t, doc_id, coalesce(computer_name, ?) as host
  from records where parser = 'hayabusa' and timestamp_utc >= '1990-01-01'
  union all
  select lower(json_extract_string(data['level'], '$')), json_extract_string(data['rule'], '$'), timestamp_utc, doc_id,
         coalesce(computer_name, ?) from records where parser = 'thor' and artifact_type = 'thor:finding'
), n as (select host, rule, count(*) as c from a group by all)
select a.host, a.lvl, a.rule, a.t, a.doc_id from a join n using (host, rule)
where a.lvl in ('critical', 'high') or (a.lvl = 'medium' and n.c <= ?)
order by a.host, a.t
"""

# event fields that say nothing about what happened, and the ones a line shows first
_NOISE = {"AuthenticationPackageName", "KeyLength", "LmPackageName", "LogonGuid", "ImpersonationLevel",
          "TransmittedServices", "SubjectUserSid", "TargetUserSid", "SubjectLogonId", "TargetLogonId", "ProcessId",
          "LogonProcessName", "IpPort", "VirtualAccount", "ElevatedToken", "RestrictedAdminMode", "TargetLinkedLogonId",
          "TargetOutboundDomainName", "TargetOutboundUserName", "SubjectDomainName", "ProcessName", "Status",
          "#attributes", "Binary", "CustomLevel"}
_FIRST = ("TargetUserName", "IpAddress", "WorkstationName", "LogonType", "ServiceName", "ImagePath", "TaskName",
          "MemberName", "TargetDomainName", "SubjectUserName", "CommandLine", "NewProcessName", "ScriptBlockText",
          "Param1", "Param3", "Value", "ShareName")
# what goes first when a digest is over its size, most routine first
_ROUTINE = [r"windows[\\/](winsxs|servicing|softwaredistribution|installer|assembly|microsoft\.net)",
            r"[\\/]recent[\\/]", r"^cookie:", r"res://", r"windows[\\/]system32[\\/](spool|driverstore|catroot)",
            r"^[^\\/]+$"]
# artifact types that say little about what happened: settings and caches any session touches
_LOW_VALUE = ("autostart:shell_extension_cached", "user_activity:ie_search_scope", "user_activity:ie_zone_policy",
              "user_activity:comdlg32", "shellbag", "registry_deleted", "rdp_bitmap_cache", "applications:mmc")
_TIER_NAMES = {4: "settings", 3: "file", 2: "browser history", 1: "other artifact", 0: "event"}


@lru_cache(maxsize=1)
def known_patterns() -> tuple[tuple[re.Pattern, str], ...]:
    """(regex, note) from reference/known_patterns.toml: each matched against a digest line, case-insensitively."""
    data = tomllib.loads((REFERENCE / "known_patterns.toml").read_text(encoding="utf-8"))
    return tuple((re.compile(p["match"], re.I), p["note"]) for p in data.get("pattern") or [])


def known(text: str) -> Optional[str]:
    for rx, note in known_patterns():
        if rx.search(text):
            return note
    return None


def _fields(text: str) -> str:
    """'Title (Channel id): {json}' -> 'Title (Channel id): k=v k=v', the telling fields first, the noise left out."""
    head, sep, rest = text.partition(": {")
    if not sep:
        return text
    try:
        d = json.loads("{" + rest)
    except ValueError:
        return text

    def flat(d):
        for k, v in d.items():
            if k in _NOISE or v in (None, "-", "", 0, "0x0"):
                continue
            if isinstance(v, dict):
                yield from flat(v)
            else:
                yield f"{k}={v}"

    def rank(f):
        k = f.split("=", 1)[0]
        return _FIRST.index(k) if k in _FIRST else len(_FIRST)
    return head + ": " + " ".join(sorted(flat(d), key=rank))


def _routine(sample: str) -> int:
    low = sample.lower()
    for n, pat in enumerate(_ROUTINE):
        if re.search(pat, low):
            return len(_ROUTINE) - n
    return 0


def window_rows(case: Any, host: str, start: datetime, end: datetime) -> tuple[str, list[dict]]:
    """(the host's name as the case has it, the window's groups of like records)."""
    h, db = case.host_db(host)
    ref_types, ref_keys = _reference_keys("Very Low", "Low")
    r = case.query(db, _DIGEST_SQL, {"fb": db.parent.name, "host": h, "s": start.isoformat(sep=" "),
                                     "e": end.isoformat(sep=" "), "skip": SKIP, "drop": DROP_TYPES, "events": EVENTS,
                                     "ext": EXT, "userdir": USERDIR, "ref_types": ref_types, "ref_keys": ref_keys},
                   limit=50000, max_text=10**9)
    return h, [dict(zip(r["columns"], x)) for x in r["rows"]]


def _items(rows: list[dict]) -> list[dict]:
    """One item per line: an event matched by several rules is one item naming them all, a URL in several history
    rows one item."""
    out, at = [], {}
    for x in rows:
        t = str(x["first"])[11:19]
        span = f"-{str(x['last'])[11:19]}" if x["n"] > 1 and x["last"] != x["first"] else ""
        sample = (x["sample"] or "").replace("\n", " ")
        prefix = x["artifact_type"] + ": "
        if sample.startswith(prefix):
            sample = sample[len(prefix):]
        title = key = None
        if x["fam"] in ("hayabusa", "evtx"):
            sample = _fields(sample)
        if x["fam"] == "evtx":
            m = re.match(r"EVTX (.*) (\d+): ", sample)
            if m and event_name(m.group(1), m.group(2)):
                sample = sample.replace(": ", f" ({event_name(m.group(1), m.group(2))}): ", 1)
        if x["fam"] == "hayabusa":
            m = re.match(r"(.*?) \(([^()]+) (\d+)\): (.*)", sample)
            if m:
                name = event_name(m.group(2), m.group(3))
                where = f"{m.group(2)} {m.group(3)}" + (f": {name}" if name else "")
                sample = f"{m.group(1)} ({where}): {m.group(4)}"
                title, key = m.group(1), ("a", str(x["first"]), where, m.group(4))
        elif x["fam"] == "webcache":
            sample = re.sub(r"^(Visited: |:\d+: )", "", sample)
            key = ("w", str(x["first"])[:16], sample)
        if key in at:
            if title:
                at[key]["titles"].append(title)
            continue
        kind = {"hayabusa": "alert", "evtx": "event"}.get(x["fam"], x["artifact_type"])
        user = f" user={x['u']}" if x["u"] else ""
        item = {"head": f"{str(x['first'])[:10]} {t}{span} x{x['n']} {kind}{user}: ", "sample": sample,
                "titles": [title] if title else [], "doc_id": x["doc_id"], "time": x["first"],
                "fam": x["fam"], "artifact_type": x["artifact_type"]}
        if key:
            at[key] = item
        out.append(item)
    for it in out:
        body = it["sample"]
        if it["titles"]:
            body = " / ".join(it["titles"]) + body[len(it["titles"][0]):]
        it["text"] = body.replace("\\\\", "\\")
        it["known"] = known(it["head"] + it["text"])
        cut = LINE_CHARS + 60 * max(0, len(it["titles"]) - 1)
        it["line"] = (it["head"] + it["text"][:cut] + f" [{it['doc_id']}]"
                      + (f" (known: {it['known']})" if it["known"] else ""))
        h = it["head"]
        # the reference's "Low" noise events (uptime reports, Kerberos tickets) after the alerts and the events
        # read for what they are
        it["tier"] = (0 if it["fam"] == "hayabusa" or (it["fam"] == "evtx" and it["artifact_type"] in EVENTS
                                                       or _noise_of(it["text"]) == "Very Low")
                      else 1 if it["fam"] == "evtx"
                      else 4 if it["artifact_type"].startswith(_LOW_VALUE)
                      else 3 if it["artifact_type"] in ("usnjrnl_record", "mft_entry")
                      else 2 if it["fam"] == "webcache" else 1)
    return out


def _noise_of(text: str) -> str:
    m = re.match(r"EVTX (.*) (\d+) \(", text)
    return (reference_events().get(f"{m.group(1)}|{m.group(2)}") or {}).get("noise", "") if m else ""


def digest_text(items: list[dict], max_chars: int = MAX_CHARS) -> str:
    """The lines within max_chars: routine lines of any kind but events go first, then by kind (settings, files,
    browser history, other artifacts; events last), each time the most routine and then the latest."""
    out, left_out = list(items), {}

    def size():
        return sum(len(it["line"]) + 1 for it in out)
    # known patterns' lines, then the routine lines, of any kind but events
    def droppable(it):
        return len(_ROUTINE) + 1 if it["known"] else _routine(it["text"])
    for it in sorted([it for it in out if it["tier"] and droppable(it)], key=lambda it: (-droppable(it), -it["tier"])):
        if size() <= max_chars:
            break
        out.remove(it)
        left_out[_TIER_NAMES[it["tier"]]] = left_out.get(_TIER_NAMES[it["tier"]], 0) + 1
    for t in (4, 3, 2, 1, 0):
        while size() > max_chars and any(it["tier"] == t for it in out):
            victim = max((it for it in out if it["tier"] == t), key=lambda it: (_routine(it["text"]), it["head"]))
            out.remove(victim)
            left_out[_TIER_NAMES[t]] = left_out.get(_TIER_NAMES[t], 0) + 1
    lines = [it["line"] for it in out]
    if left_out:
        lines.append("... left out to fit: " + ", ".join(f"{n} {k} line(s)" for k, n in left_out.items())
                     + ". Ask for a narrower window to see them.")
    return "\n".join(lines)


def window(case: Any, host: str, start: datetime, end: datetime, max_chars: int = MAX_CHARS) -> dict:
    """The lead_window tool's result."""
    h, rows = window_rows(case, host, start, end)
    items = _items(rows)
    return {"host": h, "start": _iso(start), "end": _iso(end), "lines": digest_text(items, max_chars),
            "about": ("One line per group of like records: time (UTC) or first-last, xN records, kind, the first "
                      "record, [its doc_id]. alert: a Hayabusa rule match with the event's fields; event: an event "
                      "log record's data; the rest are artifact types (webcache: browser history; usnjrnl_record and "
                      "mft_entry: files; userassist, lnk, jumplist, shellbag: what a user opened). (known: ...) marks a "
                      "common pattern, usually benign. Left out: routine event log records, registry key writes, "
                      "files without an executable, script or archive name: search finds them.")}


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(v: Any) -> datetime:
    """A record's time as naive UTC: a datetime as DuckDB gives it, or its text (2020-09-19 03:21:48.891 or
    2020-09-19T03:21:48Z). Its own, not case_query's or case_mcp's: the case summary imports this module, and its
    cache is keyed on the modules it imports (case_mcp.py, Ask AI's, isn't one)."""
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).replace(tzinfo=None) if v.tzinfo else v
    t = datetime.fromisoformat(str(v).strip().replace(" ", "T").replace("Z", "+00:00"))
    return t.astimezone(timezone.utc).replace(tzinfo=None) if t.tzinfo else t


class DuckDBReader:
    """One open DuckDB file read as case_mcp.Case is (databases, host_db, query), so the summary scores leads on the
    connection it already holds, without the Ask AI's Case (or its import)."""

    def __init__(self, con: Any, db: Path):
        self.con, self.db = con, db

    def databases(self, host: Optional[str]) -> list:
        return [(self.db, [host] if host else [])]

    def host_db(self, host: Optional[str]) -> tuple:
        return host, self.db

    def query(self, db: Path, sql: str, params: Any = None, limit: Optional[int] = None, **_: Any) -> dict:
        cur = self.con.execute(sql, params) if params is not None else self.con.execute(sql)
        rows = cur.fetchmany(limit) if limit else cur.fetchall()
        return {"columns": [d[0] for d in cur.description], "rows": [list(r) for r in rows], "truncated": False}


def reference_state() -> str:
    """What the scores depend on besides this code: the known patterns and the event reference (a hash). The case
    summary's cache key holds it, so editing either rescores every host once."""
    h = hashlib.sha256()
    for f in (REFERENCE / "known_patterns.toml", _EVENTS_FILE):
        try:
            h.update(f.read_bytes())
        except OSError:
            h.update(b"-")
    return h.hexdigest()


def from_summary(host: str, rows: list[dict]) -> list[dict]:
    """The summary's kept leads (for_summary's rows) as ranked() gives them."""
    return [{"host": host, "start": _time(r["start"]), "end": _time(r["end"]),
             "window": tuple(_time(t) for t in r["window"]), "score": r["score"], "reasons": list(r["reasons"]),
             "rules": {n: c for n, c in r["rules"]}, "levels": list(r["levels"]), "doc_ids": list(r["doc_ids"]),
             "indicators": dict(r.get("indicators") or {})}
            for r in rows]


_COLUMNS = {"doc_id", "computer_name", "artifact_type", "parser", "timestamp_utc", "data", "message", "source_path", "user"}


def for_summary(con: Any, db: Path) -> dict[str, list[dict]]:
    """{host: [its leads, highest score first]} for one database, as the case summary keeps them: start, end, window
    (start, end), score, reasons, rules [[title, matches]], levels, doc_ids, indicators; times as UTC text."""
    out: dict[str, list[dict]] = {}
    cols = {c: str(t) for c, t, *_ in con.execute("describe records").fetchall()}
    if not _COLUMNS <= set(cols) or not cols["data"].startswith("MAP("):
        return out      # a database without the columns leads read (a small or a test case's): no leads
    for lead in ranked(DuckDBReader(con, db)):
        out.setdefault(lead["host"], []).append({
            "start": _iso(lead["start"]), "end": _iso(lead["end"]), "window": [_iso(t) for t in lead["window"]],
            "score": lead["score"], "reasons": lead["reasons"],
            "rules": sorted(lead["rules"].items(), key=lambda kv: (-kv[1], kv[0])), "levels": lead["levels"],
            "doc_ids": lead["doc_ids"], "indicators": lead["indicators"]})
    return out


# ---- leads ----

_REFERENCE_SQL = """
select host, k, t, doc_id from (
  select coalesce(computer_name, $fb) as host, timestamp_utc as t, doc_id,
         json_extract_string(data['event'], '$.Event.System.Channel') || '|' || cast(data['event_id'] as varchar) as k
  from records where list_contains($types, artifact_type) and timestamp_utc >= '1990-01-01')
where list_contains($keys, k)
"""


def find(case: Any, host: Optional[str] = None) -> list[dict]:
    """The case's leads (one host's, given host), in time order per host: {host, start, end, rules {title: n},
    levels [..: critical, high, medium, or "reference" for a reference event], doc_ids [the first few]}."""
    ref_types, ref_keys = _reference_keys("Very Low")
    out: list[dict] = []
    for db, names in case.databases(host):
        r = case.query(db, _ALERTS_SQL, [db.parent.name, db.parent.name, RARE], limit=10**6, max_text=10**10)
        rows = [(h, lvl, rule, _time(t), doc) for h, lvl, rule, t, doc in r["rows"]]
        # the reference's "Very Low" noise events, when rare on the host as a medium rule must be
        ref = case.query(db, _REFERENCE_SQL, {"fb": db.parent.name, "types": ref_types, "keys": ref_keys},
                         limit=10**6, max_text=10**10)["rows"]
        counts: dict[tuple, int] = {}
        for h, k, t, doc in ref:
            counts[(h, k)] = counts.get((h, k), 0) + 1
        for h, k, t, doc in ref:
            if counts[(h, k)] <= RARE:
                channel, eid = k.rsplit("|", 1)
                rows.append((h, "reference", f"{reference_events()[k]['name']} ({channel} {eid})", _time(t), doc))
        rows.sort(key=lambda x: (x[0], x[3]))
        cur = None
        for h, lvl, rule, t, doc in rows:
            if host and h != host:
                continue
            if cur and cur["host"] == h and t - cur["end"] <= GAP:
                cur["end"] = t
            else:
                cur = {"host": h, "start": t, "end": t, "rules": {}, "levels": [], "doc_ids": []}
                out.append(cur)
            cur["rules"][rule] = cur["rules"].get(rule, 0) + 1
            if lvl not in cur["levels"]:
                cur["levels"].append(lvl)
            if len(cur["doc_ids"]) < 10:
                cur["doc_ids"].append(doc)
    return out


def lead_window(lead: dict) -> tuple[datetime, datetime]:
    s, e = lead["start"] - BEFORE, lead["end"] + AFTER
    return s.replace(microsecond=0), min(e, s + MAX_WINDOW).replace(microsecond=0)


# an IP address where a record holds one (a logon's source, an RDP connection's address, a URL's host): a version
# number (1.0.0.0) is no address
_IP = re.compile(r"(?:\b(?:IpAddress|Param3|ServerAddress|SourceAddress|ClientAddress|Address|Value)=|https?://|"
                 r":Host: )((?:\d{1,3}\.){3}\d{1,3})\b")
_LEVEL_POINTS = {"critical": 4, "high": 3, "medium": 1}
# folders a user (or a program a user runs) can write to, where a program or script is worth a look; Windows' and
# installers' own folders under ProgramData, and browser profiles, aren't
_WRITABLE = re.compile(r"(users[\\/][^\\/]+[\\/](downloads|desktop|documents|appdata[\\/]local[\\/]temp)|programdata|"
                       r"windows[\\/]temp|users[\\/]public|\$recycle\.bin)[\\/]", re.I)
_NOT_WRITABLE = re.compile(r"programdata[\\/](microsoft|package cache)[\\/]|[\\/](mozilla|google[\\/]chrome|"
                           r"microsoft[\\/]edge)[\\/]", re.I)
_EXE = re.compile(r"\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|msi)$", re.I)


def _dropped(text: str) -> bool:
    return bool(_WRITABLE.search(text) and not _NOT_WRITABLE.search(text) and _EXE.search(text.strip()))


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


def score(lead: dict, items: list[dict]) -> tuple[int, list[str]]:
    """(score, reasons): how much a lead stands out, from its records alone. Points: the highest alert level
    (critical 4, high 3, medium 1); a public IP address in an alert or event (3); a program or script written to a
    folder users can write to (2, once); a service or task whose command runs from such a folder or through
    cmd/powershell (2, once). A lead of reference events alone (no alert): 1, as a medium alert. Every alert
    matching a known pattern takes 3 off."""
    pts, why = 0, []
    lvl = next((v for v in ("critical", "high", "medium") if v in lead["levels"]), None)
    if lvl:
        pts += _LEVEL_POINTS[lvl]
        why.append(f"{lvl} alert")
    refs = [r for r in lead["rules"] if r.endswith(")") and "reference" in lead["levels"]
            and any(r.startswith(v["name"] + " (") for v in reference_events().values())]
    if "reference" in lead["levels"]:
        if not lvl:
            pts += 1
        why.append("low-noise event in the reference: " + "; ".join(refs[:2])[:100])
    public = sorted({ip for it in items if it["fam"] in ("hayabusa", "evtx", "webcache")
                     for ip in _IP.findall(it["text"]) if _public(ip)})
    if public:
        pts += 3
        why.append("public address " + ", ".join(public[:3]))
    dropped = [it for it in items if it["artifact_type"] in ("usnjrnl_record", "mft_entry") and not it["known"]
               and _dropped(it["text"])]
    if dropped:
        pts += 2
        why.append("program written to a user-writable folder: " + dropped[0]["text"][:80])
    svc = [it for it in items if it["fam"] in ("hayabusa", "evtx") and not it["known"]
           and re.search(r"ImagePath=|TaskName=", it["text"])
           and (re.search(r"ImagePath=\S*(cmd|powershell)", it["text"], re.I)
                or (_WRITABLE.search(it["text"].split("ImagePath=", 1)[-1])
                    and not _NOT_WRITABLE.search(it["text"].split("ImagePath=", 1)[-1])))]
    if svc:
        pts += 2
        why.append("service or task run from a user folder or a shell")
    alerts = [it for it in items if it["fam"] == "hayabusa"]
    if alerts and all(it["known"] for it in alerts):
        pts -= 3
        why.append("every alert matches a known pattern: " + "; ".join(sorted({it["known"] for it in alerts}))[:120])
    return pts, why


INDICATOR_LIMIT = 12    # per kind per lead
_NOT_ACCOUNT = re.compile(r"^(-|system|local service|network service|anonymous logon|n/a|null|none|guest|"
                          r"(dwm|umfd)-\d+|font driver host|window manager|cn=.*|s-1-.*|%\{.*)$", re.I)
_ACCOUNT_NAME = re.compile(r"^[\w.\- ]{1,64}$")
_NOT_ADDRESS = ("127.", "0.0.0.0", "255.255.255.255")
_TOOL = re.compile(r"\.(exe|ps1|bat|cmd|vbs|js|hta|scr)$", re.I)   # a program; libraries and packages come with installers


def field(text: str, key: str) -> list[str]:
    """A field's values in a window line ("Key=value Key=value", values with spaces): each up to the next Key=."""
    return [m.strip() for m in re.findall(rf"(?:^|\s){key}=(.*?)(?=\s+[A-Z][A-Za-z0-9]*=|$)", text)]


def indicators(items: list[dict]) -> dict:
    """What a lead's records name that another host's lead may name too (case_report/incidents.py joins them):
    accounts (TargetUserName, SubjectUserName, MemberName) and IP addresses in its alerts and events, service and
    task names (not Windows' own, under \\Microsoft\\), and the names of programs (not libraries or packages: installers bring those) written to
    user-writable folders; each sorted, at most INDICATOR_LIMIT. Machine accounts, Windows' own accounts and lines
    that match a known pattern left out."""
    acc, ips, svc, files = set(), set(), set(), set()
    for it in items:
        if it["known"]:
            continue
        text = it["text"]
        if it["fam"] in ("hayabusa", "evtx"):
            for k in ("TargetUserName", "SubjectUserName", "MemberName"):
                for a in field(text, k):
                    a = a.split("\\")[-1].split("@")[0].strip()
                    if _ACCOUNT_NAME.match(a) and not a.endswith("$") and not _NOT_ACCOUNT.match(a):
                        acc.add(a.lower())
            for k in ("ServiceName", "TaskName"):
                for v in field(text, k):
                    if k == "TaskName" and v.lower().startswith("\\microsoft\\"):
                        continue     # Windows' own tasks
                    v = v.rsplit("\\", 1)[-1].strip().lower()
                    if v:
                        svc.add(v)
        if it["fam"] in ("hayabusa", "evtx", "webcache"):
            for ip in _IP.findall(text):
                if not ip.startswith(_NOT_ADDRESS):
                    ips.add(ip)
        if it["artifact_type"] in ("usnjrnl_record", "mft_entry") and _dropped(text) and _TOOL.search(text.strip()):
            files.add(re.split(r"[\\/]", text.strip())[-1].lower())
    return {k: sorted(v)[:INDICATOR_LIMIT] for k, v in
            (("accounts", acc), ("addresses", ips), ("services", svc), ("files", files)) if v}


def ranked(case: Any, host: Optional[str] = None) -> list[dict]:
    """The leads with each one's window, score, reasons and indicators; highest score first, then time."""
    leads = find(case, host)
    for lead in leads:
        s, e = lead_window(lead)
        h, rows = window_rows(case, lead["host"], s, e)
        items = _items(rows)
        lead["window"] = (s, e)
        lead["score"], lead["reasons"] = score(lead, items)
        lead["indicators"] = indicators(items)
    return sorted(leads, key=lambda l: (-l["score"], l["host"], l["start"]))
