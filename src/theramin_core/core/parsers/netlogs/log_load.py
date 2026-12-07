#!/usr/bin/env python3
"""
th_log_load.py: firewall, VPN, proxy and syslog logs into a case's Network pseudo host, or (--host) into the host
folder of the case's system whose own logs they are (a web server's access log, a Linux server's /var/log).

Every line of each log is read the way th_log_profile.py read its sample (shapes.detect_mode / parse_line), named
by the source's profile (or the profiler's guesses, saved as a new profile), timed in UTC, and written as theramin
records to <case>/Network/Logs/<profile>/<files>.jsonl; post-processing (th_postprocess.py <case> --hosts Network)
then normalizes them into the Network host's DuckDB file and ClickHouse, like any host's.

- Times: converted here, as the Network host has no registry to give a zone: a time with no zone needs the
  profile's time_zone (or --time-zone), syslog's Mon dd hh:mm:ss a year (the profile's year, or --year; a year's
  end is followed into the next). A source missing either is not loaded, and the report says which to set.
- Records: artifact_type netlog:connection (a source and a destination), netlog:web_request (a URL or method),
  netlog:vpn (an address handed out), else netlog:message; data holds the log's own fields, its standard ones under
  data.ecs (normalize.py copies source, destination, user, url, rule and event from it) and a one-line summary.
- Each file is read once, its lines sent to their sources; a kind of line its sample didn't show goes to
  <file>-other as messages, nothing dropped. Loading the same files again replaces their records; other files of
  the same source are added beside them.
  Logs/sources.json lists what was loaded: each file's path, size, SHA-256, its records and the time zone used.
- --since/--until keep only records in that window (UTC); --max-records stops a source at that many (5 million).
- --connections: all keeps a record per line; summary keeps a source's plain connections as one
  netlog:connection_summary per device, source, destination, port, protocol and hour (its count, bytes, first and
  last time, and each connection's time and size, up to 3,600, for the beaconing score); auto (the default) does
  that for a source whose files come to 1 GB or more. Kept in full whatever the choice: denied connections (an action
  or rule saying deny, drop, block or reject), connections naming a user, VPN records, web requests and messages.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time as _time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from theramin_core.core.parsers.netlogs import fields as F
from theramin_core.core.parsers.netlogs import log_profile as LP
from theramin_core.core.parsers.netlogs import shapes as S

SOURCE_TOOL = "log_load.py"
LOGS_DIR = "Logs"
MANIFEST = "sources.json"
MAX_RECORDS = 5_000_000
SUMMARY_FROM = 1 << 30       # --connections auto: a source's files of 1 GB or more
SUMMARY_TIMES = 3600         # connection times (and sizes) kept per summary: one a second for its hour
SUMMARY = "netlog:connection_summary"
# the denies kept in full; the summary pages' DENY (case_report/netlogs.py) is the same list
DENY = re.compile(r"(deny|denied|drop|dropped|block|blocked|reject|rejected|tcp_denied)", re.I)
_MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                       "Dec"], 1)}


class TimeReader:
    """A source's time values as UTC. zone: for times that carry none; year: for syslog's Mon dd hh:mm:ss, followed
    into the next year when the months go back (December, then January)."""

    def __init__(self, zone: Optional[ZoneInfo], year: Optional[int], day_month: Optional[str], utc_clock: bool):
        self.zone, self.year, self.day_month, self.utc_clock = zone, year, day_month, utc_clock
        self._last_month = None
        self.anchor: Optional[tuple[int, int]] = None  # (year, month) of the file's last write: --year-from-mtime

    def _local(self, d: datetime) -> Optional[datetime]:
        if d.tzinfo is not None:
            return d.astimezone(timezone.utc)
        if self.utc_clock:
            return d.replace(tzinfo=timezone.utc)
        if self.zone is None:
            return None
        return d.replace(tzinfo=self.zone).astimezone(timezone.utc)

    def read(self, v: str) -> Optional[datetime]:
        v = v.strip().strip("[]")
        if not v:
            return None
        if re.fullmatch(r"\d{9,19}(\.\d+)?", v):  # Unix seconds, milliseconds, microseconds, nanoseconds
            whole = v.split(".")[0]
            n = float(v) / {10: 1, 13: 1e3, 16: 1e6, 19: 1e9}.get(len(whole), 1)
            return datetime.fromtimestamp(n, timezone.utc)
        iso = re.sub(r"\s?UTC$", "+00:00", v.replace(",", "."))
        if re.match(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d", iso):
            try:
                return self._local(datetime.fromisoformat(iso.replace(" ", "T", 1)))
            except ValueError:
                pass
        m = re.match(r"^(\d\d?)/(\d\d?)/(\d{4})[ ,]+(\d\d?):(\d\d)(?::(\d\d))?(?: ?([AP]M))?$", v, re.I)
        if m:
            a, b, y, hh, mm, ss, ampm = m.groups()
            mon, day = (int(b), int(a)) if self.day_month == "dd/mm" else (int(a), int(b))
            hh = int(hh) % 12 + (12 if ampm and ampm.upper() == "PM" else 0) if ampm else int(hh)
            return self._local(datetime(int(y), mon, day, hh, int(mm), int(ss or 0)))
        for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y/%m/%d %H:%M:%S", "%a %b %d %H:%M:%S %Y", "%b %d %Y %H:%M:%S"):
            try:
                return self._local(datetime.strptime(re.sub(r"\.\d+", "", re.sub(r" [A-Z]{2,5}$", "", v)), fmt))
            except ValueError:
                continue
        m = re.match(r"^([A-Z][a-z]{2}) +(\d\d?) (\d\d):(\d\d):(\d\d)(?:\.\d+)?$", v)  # syslog: no year
        if m and m[1] in _MONTHS and not self.year and self.anchor:
            # the file was last written in the anchor's month: a later month in it is the year before
            month = _MONTHS[m[1]]
            y = self.anchor[0] - (1 if month > self.anchor[1] else 0)
            try:
                return self._local(datetime(y, month, int(m[2]), int(m[3]), int(m[4]), int(m[5])))
            except ValueError:
                return None
        if m and m[1] in _MONTHS and self.year:
            month = _MONTHS[m[1]]
            if self._last_month and month < self._last_month - 6:  # December, then January
                self.year += 1
            self._last_month = month
            try:
                return self._local(datetime(self.year, month, int(m[2]), int(m[3]), int(m[4]), int(m[5])))
            except ValueError:
                return None
        return None


def iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if d.microsecond else d.strftime("%Y-%m-%dT%H:%M:%SZ")


def standard(rec: dict, mapping: list[tuple[str, str]], sums: set) -> dict:
    """The record's standard fields: {standard name: value}. Byte and packet fields that add up are added; an
    address:port value gives the address and the port."""
    std: dict = {}
    for name, target in mapping:
        v = rec.get(name)
        if v in (None, ""):
            continue
        if target in sums:
            try:
                std[target] = std.get(target, 0) + int(float(v))
            except ValueError:
                pass
        elif target.endswith(".ip_port"):
            side = target[:-len(".ip_port")]
            m = F._IP_PORT.match(str(v))
            if m and F.is_ip(m[1]):
                std.setdefault(f"{side}.ip", m[1])
                std.setdefault(f"{side}.port", m[2])
        else:
            std.setdefault(target, v)
    return std


# a summary's standard fields: what is the same for every connection it counts
SUMMARY_FIELDS = {"observer.hostname", "observer.product", "observer.vendor", "source.ip", "destination.ip",
                  "destination.domain", "destination.port", "network.transport"}


def keep_in_full(std: dict) -> bool:
    """A connection kept as its own record when summarizing: a deny, or one naming a user."""
    action = f"{std.get('event.action') or ''} {std.get('rule.name') or ''}"
    return bool(DENY.search(action)) or bool(std.get("user.name"))


def artifact(std: dict) -> str:
    if "vpn.assigned_ip" in std:
        return "netlog:vpn"
    if "source.ip" in std and ("destination.ip" in std or "destination.domain" in std):
        return "netlog:connection"
    if "url.original" in std or "http.request.method" in std:
        return "netlog:web_request"
    return "netlog:message"


def summary(at: str, std: dict, rec: dict) -> str:
    """One line for the record search's Message: what happened, in the log's own words where it has them."""
    dev = std.get("observer.hostname") or rec.get("syslog.host")
    pre = f"[{dev}] " if dev else ""
    def ep(side):
        ip, port = std.get(f"{side}.ip") or std.get(f"{side}.domain"), std.get(f"{side}.port")
        return f"{ip}:{port}" if ip and port else (ip or "?")
    if at == "netlog:web_request":
        who = std.get("source.ip")
        parts = [std.get("http.request.method"), std.get("url.original"), std.get("http.response.status_code"),
                 f"from {who}" if who else None, f"{std['destination.bytes']} bytes" if std.get("destination.bytes") else None]
        return pre + " ".join(str(p) for p in parts if p)
    if at in ("netlog:connection", "netlog:vpn"):
        parts = [std.get("event.action") or std.get("rule.name"), std.get("network.transport"),
                 f"{ep('source')} -> {ep('destination')}"]
        if at == "netlog:vpn":
            parts.append(f"assigned {std['vpn.assigned_ip']}")
        if std.get("user.name"):
            parts.append(f"user {std['user.name']}")
        total = sum(int(std[k]) for k in ("source.bytes", "destination.bytes", "network.bytes")
                    if str(std.get(k, "")).isdigit())
        if total:
            parts.append(f"{total} bytes")
        return pre + " ".join(str(p) for p in parts if p)
    msg = std.get("message") or rec.get("syslog.message") or rec.get("message")
    if msg:
        app = rec.get("syslog.app")
        return pre + (f"{app}: " if app else "") + str(msg)[:500]
    app = rec.get("syslog.app")
    own = [(k, v) for k, v in rec.items() if not k.startswith("syslog.")]
    return pre + (f"{app}: " if app else "") + " ".join(f"{k}={v}" for k, v in own[:10])


def _zone(name: Optional[str]) -> Optional[ZoneInfo]:
    if not name:
        return None
    try:
        return ZoneInfo("UTC" if name.upper() in ("UTC", "Z", "GMT") else name)
    except (ZoneInfoNotFoundError, ValueError):
        raise SystemExit(f"ERROR: {name!r} is not a time zone (use a name such as UTC or America/New_York)")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def target_dir(case: Path, host: Optional[str] = None) -> tuple[Optional[Path], Optional[str]]:
    """Where the records go: --host's folder (LP.host_folder), else the Network pseudo host; or why they can't."""
    problem = LP.case_problem(case) or LP.host_name_problem(host)
    if problem:
        return None, problem
    d = LP.host_folder(case, host)
    if d.name != LP.NETWORK_HOST:
        return d, None
    return network_dir(case)


def network_dir(case: Path) -> tuple[Optional[Path], Optional[str]]:
    """The case's Network pseudo host, or why it can't be: a host folder of that name (letter case aside) that
    isn't one, an imaged system called NETWORK."""
    problem = LP.case_problem(case)
    if problem:
        return None, problem
    for d in case.iterdir():
        if d.is_dir() and d.name.lower() == LP.NETWORK_HOST.lower():
            from theramin_core.core.postprocess import is_host_folder
            if is_host_folder(d) and not (d / LOGS_DIR).is_dir():
                return None, (f"{d} is the host folder of a system named {d.name}, not the Network pseudo host: "
                              "rename that host before loading network logs")
            return d, None
    return case / LP.NETWORK_HOST, None


class Loader:
    def __init__(self, case: Path, since: Optional[datetime] = None, until: Optional[datetime] = None,
                 time_zone: Optional[str] = None, year: Optional[int] = None, max_records: int = MAX_RECORDS,
                 sample: int = S.SAMPLE_LINES, out=sys.stdout, host: Optional[str] = None,
                 year_from_mtime: bool = False, connections: str = "auto"):
        self.case, self.since, self.until = case, since, until
        self.connections = connections
        self.year_from_mtime = year_from_mtime
        self.time_zone, self.year, self.max_records, self.sample, self.out = time_zone, year, max_records, sample, out
        self.net, problem = target_dir(case, host)
        if problem:
            raise SystemExit(f"ERROR: {problem}")
        self.host = self.net.name  # the records' computer_name: the folder's name, as theramin names a host
        self.new_host = not LP.is_host_dir(self.net)
        self.profiles_dir = self.net / LP.PROFILES_DIR

    def say(self, text: str) -> None:
        print(text, file=self.out, flush=True)

    def plan(self, paths: list[Path]) -> tuple[list[dict], list[str]]:
        """Each source with its reading, its profile (new ones saved) and whether it can be loaded."""
        sources, problems = LP.collect(paths, self.sample)
        profiles = LP.load_profiles(self.profiles_dir)
        infos = []
        for src in sources:
            info = LP.read_source(src, profiles)
            if src.profile_path is None:
                info["saved"] = src.profile_path = LP.save_profile(self.profiles_dir, src, info["guesses"], info["time"])
                src.profile = LP.tomllib.loads(src.profile_path.read_text(encoding="utf-8"))
            prof = src.profile or {}
            t = info["time"]
            own_zoneless = t.get("needs_zone") and t.get("field") and t["field"] != "syslog.timestamp"
            # --time-zone is the collector's (its syslog headers'); a record's own zoneless time that is hours from
            # its header is in the device's zone, which only its profile can say (Snare's PCs, 4:00 from the header)
            zone = prof.get("time_zone") or (None if own_zoneless and info.get("offset") else self.time_zone)
            year = prof.get("year") or self.year
            why = []
            if t.get("field") and t.get("needs_zone") and not zone:
                if own_zoneless and info.get("offset") and self.time_zone:
                    why.append(f"its own times ({t['field']}) carry no zone and differ from the syslog header "
                               f"({info['offset'].split(': ', 1)[1]}): set the device's time_zone in its profile")
                else:
                    why.append("its times carry no zone: set time_zone in the profile, or give --time-zone")
            if t.get("no_year") and not year and not self.year_from_mtime:
                why.append("syslog's times have no year: set year in the profile, or give --year")
            info.update(zone=zone, year=int(year) if year else None, blocked=why)
            infos.append(info)
        return infos, problems

    def _writer(self, name: str, group: str, files: list[Path], info: Optional[dict]) -> dict:
        """One source's output (or, info None, the lines of kinds its files' samples didn't show)."""
        table = F.load_table()
        guesses = info["guesses"] if info else []
        t = info["time"] if info else {}
        prof = (info["source"].profile or {}) if info else {}
        key = hashlib.sha1("\n".join(str(f.resolve()) for f in files).encode("utf-8", "surrogateescape")).hexdigest()[:12]
        out_dir = self.net / LOGS_DIR / name
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"{LP.file_stem(files[0]) or 'log'}-{key}.jsonl"
        pick = lambda std: next((g.name for g in guesses if g.std == std), None)
        size = sum(f.stat().st_size for f in files)
        summarize = self.connections == "summary" or (self.connections == "auto" and size >= SUMMARY_FROM)
        return {
            "summarize": summarize, "agg": {},
            "name": name, "group": group, "files": files, "info": info, "path": out_path,
            "fh": open(out_path.with_suffix(".jsonl.part"), "w", encoding="utf-8", errors="surrogateescape"),
            "mapping": [(g.name, g.std) for g in guesses if g.std],
            "sums": {std for std, spec in table.fields.items() if spec["sum"]},
            # lines of a kind the sample didn't show: the command line's zone and year (the collector's), as for
            # any syslog header
            "reader": TimeReader(_zone(info["zone"] if info else self.time_zone), info["year"] if info else self.year,
                                 t.get("day_month") or prof.get("day_month") or None, utc_clock=bool(t.get("utc"))),
            "time": pick("@timestamp"), "date": pick("@timestamp.date"), "clock": pick("@timestamp.clock"),
            "counts": Counter(), "kinds": Counter(), "started": _time.time(), "t": t,
        }

    def _write(self, w: dict, f: Path, n: int, rec: dict) -> None:
        when = None
        r = w["reader"]
        field = w["time"] or (None if w["info"] else next((k for k in ("syslog.timestamp", "timestamp")
                                                          if isinstance(rec.get(k), str)), None))
        if field and isinstance(rec.get(field), str):
            when = r.read(rec[field])
        elif w["date"] and w["clock"] and rec.get(w["date"]) and rec.get(w["clock"]):
            d = rec[w["date"]].replace("/", "-") if re.match(r"^\d{4}/", rec[w["date"]]) else rec[w["date"]]
            when = r.read(f"{d} {rec[w['clock']]}")
        c = w["counts"]
        if when is None:
            c["no_time"] += 1
        elif (self.since and when < self.since) or (self.until and when > self.until):
            c["outside_window"] += 1
            return
        if c["records"] >= self.max_records:
            c["over_max_records"] += 1
            return
        std = standard(rec, w["mapping"], w["sums"])
        at = artifact(std)
        if w["summarize"] and at == "netlog:connection" and when is not None and not keep_in_full(std):
            self._add(w, f, std, when)
            c["summarized"] += 1
            return
        data = dict(rec)
        data.update({"ecs": {k: v for k, v in std.items() if not k.startswith("@timestamp")},
                     "summary": summary(at, std, rec), "log_source": w["name"], "line": n})
        envelope = {
            "artifact_type": at, "kind": "event", "computer_name": self.host, "user": std.get("user.name"),
            "source_tool": SOURCE_TOOL, "source_path": str(f), "timestamp": iso(when) if when else None,
            "timestamp_desc": ("Syslog Received" if field == "syslog.timestamp" else "Logged") if when else None,
            "data": data,
        }
        w["fh"].write(json.dumps(envelope, ensure_ascii=False, default=str) + "\n")
        c["records"] += 1
        w["kinds"][at] += 1

    @staticmethod
    def _add(w: dict, f: Path, std: dict, when: datetime) -> None:
        """A plain connection into its hour's summary."""
        hour = when.replace(minute=0, second=0, microsecond=0)
        key = (std.get("observer.hostname"), std.get("source.ip"), std.get("destination.ip") or std.get("destination.domain"),
               std.get("destination.port"), str(std.get("network.transport") or "").lower() or None, hour)
        a = w["agg"].get(key)
        size = sum(int(std[k]) for k in ("source.bytes", "destination.bytes", "network.bytes") if str(std.get(k, "")).isdigit())
        if a is None:
            a = w["agg"][key] = {"count": 0, "bytes": 0, "first": when, "last": when, "times": [], "sizes": [],
                                 "std": {k: v for k, v in std.items() if k in SUMMARY_FIELDS}, "file": str(f)}
        a["count"] += 1
        a["bytes"] += size
        a["first"], a["last"] = min(a["first"], when), max(a["last"], when)
        if len(a["times"]) < SUMMARY_TIMES:
            a["times"].append(int(when.timestamp()))
            a["sizes"].append(size)

    def _write_summaries(self, w: dict) -> None:
        """Each hour's summary as one record, in time order."""
        for key in sorted(w["agg"], key=lambda k: (k[5], str(k[1]), str(k[2]), str(k[3]))):
            a = w["agg"][key]
            std = dict(a["std"])
            std["network.bytes"] = a["bytes"]
            dev = std.get("observer.hostname")
            dst = f"{key[2]}:{key[3]}" if key[3] else str(key[2])
            line = (f"{'[' + dev + '] ' if dev else ''}{(key[4] or '').upper() + ' ' if key[4] else ''}{key[1]} -> {dst}: "
                    f"{a['count']} connection{'s' if a['count'] != 1 else ''}, {a['bytes']} bytes, "
                    f"{a['first'].strftime('%H:%M:%S')} to {a['last'].strftime('%H:%M:%S')}")
            order = sorted(range(len(a["times"])), key=lambda i: a["times"][i])
            data = {"count": a["count"], "bytes": a["bytes"], "first": iso(a["first"]), "last": iso(a["last"]),
                    "hour": iso(key[5]), "times": [a["times"][i] for i in order], "sizes": [a["sizes"][i] for i in order],
                    "times_kept": len(a["times"]), "ecs": std, "summary": line, "log_source": w["name"]}
            envelope = {"artifact_type": SUMMARY, "kind": "event", "computer_name": self.host, "user": None,
                        "source_tool": SOURCE_TOOL, "source_path": a["file"], "timestamp": iso(a["first"]),
                        "timestamp_desc": "First Seen (hour summary)", "data": data}
            w["fh"].write(json.dumps(envelope, ensure_ascii=False, default=str) + "\n")
            w["counts"]["records"] += 1
            w["kinds"][SUMMARY] += 1
        w["agg"].clear()

    def load_all(self, infos: list[dict]) -> list[dict]:
        """Every file read once: each line to its source's output. Lines of a source that can't be loaded yet (no
        zone, no year) are counted; lines of a kind the sample didn't show go to <file>-other as messages."""
        writers, by_file = [], {}
        for info in infos:
            src = info["source"]
            if info["blocked"]:
                continue
            name = (src.profile or {}).get("name") or LP.profile_name(src)
            w = self._writer(name, src.key, sorted(src.files), info)
            writers.append(w)
            for f in src.files:
                by_file.setdefault(f, {})[src.key] = w
        blocked_keys = {(f, i["source"].key) for i in infos if i["blocked"] for f in i["source"].files}
        for f in sorted(by_file):
            sample = S.sample_lines(f, self.sample)
            mode = S.detect_mode(sample)
            if mode is None:
                continue
            for g in S.read_groups(sample):  # the CSV payloads the profile saw
                if g.mode is not None:
                    mode.csv_payloads.update(g.mode.csv_payloads)
            routes, other, state = by_file[f], None, {}
            if self.year_from_mtime:  # each file's own year (a copy that keeps modified times: UAC's)
                last = datetime.fromtimestamp(f.stat().st_mtime, timezone.utc)
                for w in routes.values():
                    w["reader"].anchor = (last.year, last.month)
            with S.open_lines(f) as lines:
                for n, line in enumerate(lines, 1):
                    item = S.parse_line(line, mode, state)
                    if item is None:
                        continue
                    w = routes.get(item.key)
                    if w is None:
                        if (f, item.key) in blocked_keys:
                            continue
                        if other is None:
                            other = self._writer(f"{LP.file_stem(f) or 'log'}-other", "other", [f], None)
                            if self.year_from_mtime:
                                last = datetime.fromtimestamp(f.stat().st_mtime, timezone.utc)
                                other["reader"].anchor = (last.year, last.month)
                            writers.append(other)
                        w = other
                    self._write(w, f, n, item.rec)
        results = []
        for w in writers:
            if w["agg"]:
                self._write_summaries(w)
            w["fh"].close()
            w["path"].with_suffix(".jsonl.part").replace(w["path"])
            Path(str(w["path"]) + ".zst").unlink(missing_ok=True)  # the last load's, compressed by post-processing
            info, c = w["info"], w["counts"]
            entry = {
                "profile": w["name"], "group": w["group"], "output": str(w["path"].relative_to(self.net)),
                "loaded": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "time_field": w["t"].get("field"),
                "time_zone": (info["zone"] if info else None) or ("UTC" if w["t"].get("utc") else None),
                "year": info["year"] if info else None,
                "since": iso(self.since) if self.since else None, "until": iso(self.until) if self.until else None,
                "connections": "summary" if w["summarize"] else "all",
                "records": c["records"], "kinds": dict(w["kinds"]),
                "summarized": c["summarized"],   # connections counted in the summaries, not records of their own
                "skipped": {k: v for k, v in c.items() if k not in ("records", "summarized") and v},
                "files": [{"path": str(f), "size": f.stat().st_size, "sha256": _sha256(f),
                           "modified": datetime.fromtimestamp(f.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
                          for f in w["files"]],
                "seconds": round(_time.time() - w["started"], 1),
            }
            self._manifest(entry)
            results.append(entry)
        return results

    def _manifest(self, entry: dict) -> None:
        path = self.net / LOGS_DIR / MANIFEST
        try:
            current = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            current = {"loads": []}
        current["loads"] = [e for e in current.get("loads", []) if e.get("output") != entry["output"]] + [entry]
        path.write_text(json.dumps(current, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    def mark_host(self, paths: list[Path]) -> None:
        """The Triage-Timestamp file that makes the folder a host folder for post-processing and the case server."""
        self.net.mkdir(parents=True, exist_ok=True)
        with open(self.net / f"Triage-Timestamp-{self.host}.txt", "a", encoding="utf-8") as f:
            what = "Network logs" if self.host == LP.NETWORK_HOST else "Logs"   # --host: the system's own
            f.write(f"{what} from {', '.join(str(p) for p in paths)} loaded! "
                    f"{datetime.now().strftime('%a %b %d %H:%M:%S %Z %Y')}\n")


def _day(text: str, end: bool) -> datetime:
    try:
        d = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise SystemExit(f"ERROR: not a date: {text} (YYYY-MM-DD, or YYYY-MM-DDTHH:MM:SS)")
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    if end and len(text) <= 10:
        d += timedelta(days=1) - timedelta(microseconds=1)
    return d


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="th_log_load.py", description=__doc__.split("\n\n")[1].strip(),
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", type=Path, help="log files or folders (read recursively)")
    ap.add_argument("--case", type=Path, required=True, help="the case folder: records go to its Network pseudo host")
    ap.add_argument("--host", help="the case's host whose own logs these are: its folder (letter case aside; a new "
                    "one when there's none) in place of the Network host")
    ap.add_argument("--since", help="only records at or after this UTC date or time")
    ap.add_argument("--until", help="only records at or before this UTC date (the whole day) or time")
    ap.add_argument("--time-zone", help="for sources whose times carry no zone and whose profile names none")
    ap.add_argument("--year", type=int, help="for syslog times with no year, when the profile has none")
    ap.add_argument("--year-from-mtime", action="store_true",
                    help="syslog times with no year take it from their file's modified time (a month after it: the "
                         "year before); for copies that keep it, such as UAC's")
    ap.add_argument("--max-records", type=int, default=MAX_RECORDS, help="stop a source at this many records")
    ap.add_argument("--sample", type=int, default=S.SAMPLE_LINES, help="lines profiled from the start of each file")
    ap.add_argument("--connections", choices=("auto", "all", "summary"), default="auto",
                    help="plain connections as one record each (all), as hourly summaries per source, destination "
                         "and port (summary), or summaries for sources of 1 GB or more (auto, the default)")
    ap.add_argument("--dry-run", action="store_true", help="say what would be loaded; write only new profiles")
    args = ap.parse_args(argv)

    missing = [str(p) for p in args.paths if not p.exists()]
    if missing:
        print(f"ERROR: not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    _zone(args.time_zone)
    loader = Loader(args.case, _day(args.since, False) if args.since else None,
                    _day(args.until, True) if args.until else None, args.time_zone, args.year, args.max_records,
                    args.sample, host=args.host, year_from_mtime=args.year_from_mtime, connections=args.connections)
    if loader.host != LP.NETWORK_HOST:
        print(f"Into the host {loader.host}" + (" (a new host folder)" if loader.new_host else "") + f": {loader.net}")
    infos, problems = loader.plan(args.paths)
    binary = [p for p in problems if p.endswith(": not text (skipped)")]
    for p in problems:
        if p not in binary:
            print(f"WARNING: {p}", file=sys.stderr)
    if binary:  # a Linux /var/log always has some: the systemd journal, wtmp, btmp, lastlog, sysstat's files
        names = sorted({Path(p.split(": not text")[0]).name.split("@")[0] for p in binary})
        print(f"{len(binary)} binary file(s) not read as text: {', '.join(names[:8])}"
              + (f" and {len(names) - 8} more" if len(names) > 8 else ""))
    if not infos:
        print("No logs found.")
        return 1
    ready = [i for i in infos if not i["blocked"]]
    for i in infos:
        src = i["source"]
        state = "not loaded: " + "; ".join(i["blocked"]) if i["blocked"] else "to load"
        print(f"{src.key}: {src.lines:,} lines sampled from {len(src.files)} file(s), profile "
              f"{src.profile_path.name if src.profile_path else '-'} -- {state}")
    if args.dry_run or not ready:
        if not ready:
            print(f"Nothing to load. Profiles: {loader.profiles_dir}")
        return 0 if args.dry_run else 1
    loader.mark_host(args.paths)
    total = 0
    for e in loader.load_all(infos):
        total += e["records"]
        skipped = ", ".join(f"{v:,} {k.replace('_', ' ')}" for k, v in e["skipped"].items() if v)
        what = "lines of kinds not in the sample" if e["group"] == "other" else e["group"]
        summed = f"; {e['summarized']:,} connections in {e['kinds'].get(SUMMARY, 0):,} hourly summaries" if e["summarized"] else ""
        print(f"loaded {what}: {e['records']:,} records{summed} -> {e['output']}" + (f" ({skipped})" if skipped else ""))
    # the form of every th_ parser's count ("th_x.py: N records"), which theramin's step line reads: without it the
    # step counted the JSONL files' lines and left out every file over 200 MB
    print(f"th_log_load.py: {total} records -> {loader.net}. Next: th_postprocess.py {args.case} --hosts {loader.host}")
    blocked = [i for i in infos if i["blocked"]]
    return 0 if not blocked else 3


if __name__ == "__main__":
    sys.exit(main())
