#!/usr/bin/env python3
"""
th_log_profile.py: what a folder of logs holds, before any of it goes into a case.

Firewall, VPN, proxy and syslog files of any make: for each kind of log found (rotated and compressed files of one
source are one), its shape (shapes.py), the standard field each of its fields looks like and how that was decided
(fields.py, reference/log_fields.toml), the largest byte counts sampled, the share of denied traffic, the kinds of
message in free text, and which questions it can answer (connections, large transfers, beaconing, scanning, logons,
VPN sessions). Nothing is written to a case's records.

Each source's reading is saved as a profile, a small TOML file the analyst corrects where a guess is wrong. With
--case, profiles go to the case's Network pseudo host (<case>/Network/Logs/profiles/), where the logs of devices
that weren't imaged go, and are reused: a later run on the same source takes the profile's answers, and a profile
already there is never overwritten (it may hold the analyst's corrections).

Reads the first lines of each file (--sample, 2000 by default; a big plain file also from its middle and end), so
it is quick on any size of log.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from theramin_core.core.parsers.netlogs import fields as F
from theramin_core.core.parsers.netlogs import shapes as S

NETWORK_HOST = "Network"
RARE = 0.02  # fields in fewer records than this are listed on one line (a kernel's boot parameters among iptables')
PROFILES_DIR = Path("Logs") / "profiles"
SKIP_SUFFIXES = {".evtx", ".duckdb", ".exe", ".dll", ".zip", ".7z", ".rar", ".e01", ".pcap", ".pcapng", ".png",
                 ".jpg", ".pdf", ".xlsx", ".docx", ".db", ".sqlite"}
SHAPE_TEXT = {"w3c": "W3C extended (#Fields:)", "zeek": "Zeek (#fields, tab-separated)",
              "clf": "an access log (Apache, nginx: NCSA common or combined)",
              "apache_error": "Apache 2.4's error log", "json": "JSON lines",
              "csv": "delimited", "kv": "key=value", "cef": "CEF", "leef": "LEEF", "sd": "RFC 5424 structured data",
              "text": "free text"}
SYSLOG_TEXT = {"rfc5424": "an RFC 5424 syslog header", "rfc3339": "a syslog header with an RFC 3339 time",
               "rfc3164": "a BSD (RFC 3164) syslog header", "pri": "a syslog priority only"}
DELIM_TEXT = {",": "commas", "\t": "tabs", "|": "|", ";": ";", " ": "spaces"}


@dataclass
class Source:
    """One kind of log across files: its groups merged."""
    key: str
    shape: str
    syslog: Optional[str]
    delimiter: Optional[str]
    header: Optional[list]
    has_header_row: bool
    files: list = field(default_factory=list)
    lines: int = 0
    records: list = field(default_factory=list)
    texts: list = field(default_factory=list)
    hosts: Counter = field(default_factory=Counter)
    no_year: bool = False
    meta: dict = field(default_factory=dict)
    profile: Optional[dict] = None          # the saved profile it matched
    profile_path: Optional[Path] = None

    @property
    def keys(self) -> set:
        seen = Counter(k for r in self.records for k in r)
        n = max(len(self.records), 1)
        return {k for k, c in seen.items() if c >= 0.3 * n and not k.startswith("syslog.")}

    @property
    def positional(self) -> bool:
        return self.shape == "csv" and not self.has_header_row


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a | b else 1.0


def file_stem(path: Path) -> str:
    """A log file's name without its rotation and compression suffixes or a date (fw.log.3.gz, fw-2026-11-20.log -> fw)."""
    stem = path.name.lower()
    stem = re.sub(r"(\.(gz|bz2|zst|\d+|log|txt|jsonl?|csv))+$", "", stem)
    return re.sub(r"[-_.]?\d{4}-?\d\d-?\d\d.*$", "", stem)


def same_source(src: Source, g: S.Group, g_file: Optional[Path] = None) -> bool:
    if (src.key, src.shape, src.syslog is None) != (g.key, g.shape, g.syslog is None):
        return False
    if src.header or g.header:
        if src.positional:
            return abs(len(src.header or []) - len(g.header or [])) <= 2
        return src.header == g.header
    if src.shape == "text" and src.syslog is None:  # free text files: one source only when one file rotated
        return file_stem(src.files[0]) == file_stem(g_file) if src.files and g_file else False
    if src.shape == "text":
        return True
    keys = {k for r in g.records for k in r if not k.startswith("syslog.")}
    return jaccard(src.keys, keys) >= 0.5 or src.keys <= keys or keys <= src.keys


def log_files(paths: list[Path]) -> list[Path]:
    out = []
    for p in paths:
        cands = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
        for f in cands:
            suffixes = {s.lower() for s in f.suffixes}
            if suffixes & SKIP_SUFFIXES or f.name.startswith("."):
                continue
            out.append(f)
    return out


def collect(paths: list[Path], sample: int = S.SAMPLE_LINES, progress=None) -> tuple[list[Source], list[str]]:
    sources: list[Source] = []
    problems = []
    files = log_files(paths)
    for i, f in enumerate(files):
        if progress:
            progress(i + 1, len(files), f)
        if not S.is_text_file(f):
            problems.append(f"{f}: not text (skipped)")
            continue
        try:
            lines = S.sample_lines(f, sample)
            groups = S.read_groups(lines, len(lines))  # the middle's and end's lines kept too
        except (OSError, EOFError, ValueError, RuntimeError) as e:
            problems.append(f"{f}: {e}")
            continue
        for g in groups:
            src = next((s for s in sources if same_source(s, g, f)), None)
            if src is None:
                src = Source(key=g.key, shape=g.shape, syslog=g.syslog, delimiter=g.delimiter, header=g.header,
                             has_header_row=g.has_header_row)
                sources.append(src)
            src.files.append(f)
            src.lines += g.lines
            cap = sample + 2 * S.TAIL_LINES
            src.records.extend(g.records[:max(cap - len(src.records), 0)])
            src.texts.extend(g.texts[:max(cap - len(src.texts), 0)])
            src.hosts.update(g.hosts)
            src.no_year = src.no_year or g.no_year
            for k, v in g.meta.items():
                src.meta.setdefault(k, v)
    sources.sort(key=lambda s: -s.lines)
    return sources, problems


# --- profiles ---------------------------------------------------------------------------------------------------
def profile_name(src: Source) -> str:
    """The group and the first file's name, without its rotation and compression suffixes (fw.log.3.gz -> fw)."""
    stem = file_stem(src.files[0]) if src.files else ""
    name = src.key.lower() + (f"-{stem}" if stem and stem not in src.key.lower() else "")
    return re.sub(r"[^a-z0-9._-]+", "-", name).strip("-.") or "log"


def load_profiles(folder: Optional[Path]) -> list[tuple[Path, dict]]:
    out = []
    if folder and folder.is_dir():
        for p in sorted(folder.glob("*.toml")):
            try:
                out.append((p, tomllib.loads(p.read_text(encoding="utf-8"))))
            except (OSError, tomllib.TOMLDecodeError) as e:
                print(f"WARNING: {p}: {e} (not used)", file=sys.stderr)
    return out


def match_profile(src: Source, profiles: list[tuple[Path, dict]]) -> Optional[tuple[Path, dict]]:
    for path, prof in profiles:
        if prof.get("group") != src.key or prof.get("shape") != src.shape:
            continue
        if src.header and prof.get("header") and not src.positional and prof["header"] != src.header:
            continue
        keys = set(prof.get("match", {}).get("keys", []))
        if keys and src.keys and jaccard(keys, src.keys) < 0.5 and not (keys <= src.keys or src.keys <= keys):
            continue
        return path, prof
    return None


def _q(s) -> str:
    return json.dumps(str(s), ensure_ascii=False)


def _arr(items) -> str:
    return "[" + ", ".join(_q(x) for x in items) + "]"


def profile_toml(src: Source, guesses: list[F.Guess], time: dict) -> str:
    lines = [
        "# theramin log profile (th_log_profile.py): how one source's logs are read. Put a wrong guess right under",
        "# [fields] (a standard field from reference/log_fields.toml, or \"\" to keep the field under its own name);",
        "# set time_zone (e.g. \"Europe/London\") when the times carry none. th_log_profile.py never overwrites it.",
        f"name = {_q(profile_name(src))}",
        f"group = {_q(src.key)}",
        f"shape = {_q(src.shape)}",
    ]
    if src.syslog:
        lines.append(f"syslog = {_q(src.syslog)}")
    if src.delimiter:
        lines.append(f"delimiter = {_q(src.delimiter)}")
    if src.header:
        lines.append(f"header = {_arr(src.header)}")
        lines.append(f"header_row = {'true' if src.has_header_row else 'false'}")
    lines.append(f"time_field = {_q(time.get('field') or '')}")
    lines.append(f"time_format = {_q(time.get('format') or '')}")
    lines.append('time_zone = ""')
    if time.get("no_year"):
        lines.append('year = ""  # the year of the first line: syslog\'s Mon dd hh:mm:ss has none')
    lines.append(f"files = {_arr(sorted({f.name for f in src.files})[:20])}")
    lines += ["", "[match]", f"keys = {_arr(sorted(src.keys))}", "", "[fields]"]
    for g in guesses:
        how = f"  # {g.how}" if g.how else ""
        lines.append(f"{_q(g.name)} = {_q(g.std or '')}{how}")
    return "\n".join(lines) + "\n"


def save_profile(folder: Path, src: Source, guesses: list[F.Guess], time: dict) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    base = profile_name(src)
    path, n = folder / f"{base}.toml", 2
    while path.exists():
        path, n = folder / f"{base}-{n}.toml", n + 1
    path.write_text(profile_toml(src, guesses, time), encoding="utf-8")
    return path


# --- reading one source -----------------------------------------------------------------------------------------
def time_info(src: Source, guesses: list[F.Guess]) -> dict:
    """The field its times come from, their format, and whether the analyst must give a time zone."""
    pick = next((g for g in guesses if g.std == "@timestamp"), None)
    if pick is None:
        d = next((g for g in guesses if g.std == "@timestamp.date"), None)
        c = next((g for g in guesses if g.std == "@timestamp.clock"), None)
        if d and c:
            # W3C times are UTC (IIS) unless the file says "#Time Format: Local" (Windows Firewall)
            utc = src.shape == "w3c" and src.meta.get("time format", "").lower() != "local"
            return {"field": f"{d.name} + {c.name}", "format": "date and time of day", "needs_zone": not utc,
                    "utc": utc}
        return {"field": None, "format": None, "needs_zone": False}
    formats = Counter()
    for r in src.records:
        v = r.get(pick.name)
        if isinstance(v, str):
            tf = F.time_format(v)
            if tf:
                formats[tf] += 1
    if not formats:
        return {"field": pick.name, "format": "not recognised", "needs_zone": True}
    (label, zoned), _ = formats.most_common(1)[0]
    info = {"field": pick.name, "format": label, "needs_zone": not zoned, "no_year": "no year" in label}
    if label.startswith("mm/dd/yyyy"):  # or dd/mm: the values decide when a day is over 12
        order = F.day_month_order([r[pick.name] for r in src.records if isinstance(r.get(pick.name), str)])
        info["format"] = label.replace("mm/dd", order) if order else \
            label + " (or dd/mm/yyyy: no day over 12 in the sample; say which in the profile)"
        info["day_month"] = order
    return info


def _wall(v: str):
    """A time value as a naive datetime (its wall clock) and its UTC offset in minutes when it has one."""
    from datetime import datetime
    v = v.strip().strip("[]")
    for fmt, zoned in (("%d/%b/%Y:%H:%M:%S %z", True), ("%Y-%m-%dT%H:%M:%S%z", True), ("%a %b %d %H:%M:%S %Y", False),
                       ("%b %d %Y %H:%M:%S", False), ("%Y/%m/%d %H:%M:%S", False), ("%Y-%m-%d %H:%M:%S", False)):
        try:
            d = datetime.strptime(re.sub(r"\.\d+", "", v), fmt)
        except ValueError:
            continue
        off = int(d.utcoffset().total_seconds() // 60) if zoned and d.utcoffset() is not None else None
        return d.replace(tzinfo=None), off
    return None, None


def header_offset(src: Source, guesses: list[F.Guess]) -> Optional[str]:
    """How far the syslog header's time (when the collector received the line, no zone) is from the record's own:
    a whole number of hours says the two clocks' zones differ, and when the record's time has its offset, which
    zone the collector wrote in."""
    from datetime import datetime
    own = next((g.name for g in guesses if g.std == "@timestamp" and not g.name.startswith("syslog.")), None)
    if not own:
        return None
    diffs, offsets = [], Counter()
    for r in src.records[:500]:
        h, v = r.get("syslog.timestamp"), r.get(own)
        if not isinstance(h, str) or not isinstance(v, str):
            continue
        d, off = _wall(v)
        if d is None:
            continue
        try:
            hd = datetime.strptime(f"{d.year} " + " ".join(h.split()[:3]).split(".")[0], "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        diffs.append((hd - d).total_seconds() / 60)
        if off is not None:
            offsets[off] += 1
    if len(diffs) < 3:
        return None
    diffs.sort()
    mid = diffs[len(diffs) // 2]
    quarter = int(round(mid / 15) * 15)
    if abs(mid - quarter) > 5 or abs(quarter) < 15:
        return None
    sign = "ahead of" if quarter > 0 else "behind"
    text = f"Syslog header: {abs(quarter) // 60}:{abs(quarter) % 60:02d} {sign} the record's own time"
    if offsets:
        off = offsets.most_common(1)[0][0] + quarter
        zone = "UTC" if off == 0 else f"UTC{'+' if off > 0 else '-'}{abs(off) // 60:02d}:{abs(off) % 60:02d}"
        text += f": the collector wrote {zone}"
    else:
        text += ": the device's clock and the collector's are in different zones"
    return text


def note_case_senders(infos: list[dict], hosts: list[str]) -> None:
    """Syslog senders named like a host of the case: said, not moved. A syslog name isn't proof it is the imaged
    system, and a collector's file stays whole in the Network host."""
    known = {h.lower(): h for h in hosts if h.lower() != NETWORK_HOST.lower()}
    for info in infos:
        hit = sorted({known[h.lower()] for h in info["source"].hosts if h.lower() in known})
        if hit:
            info["case_senders"] = hit


def read_source(src: Source, profiles: list[tuple[Path, dict]]) -> dict:
    matched = match_profile(src, profiles)
    prof_fields = None
    if matched:
        src.profile_path, src.profile = matched
        prof_fields = src.profile.get("fields", {})
    guesses = F.guess_fields(src.records, positional=src.positional, profile=prof_fields)
    time = time_info(src, guesses)
    if src.profile and src.profile.get("time_zone"):
        time["zone"] = src.profile["time_zone"]
    info = {"source": src, "guesses": guesses, "time": time, "answers": F.answers(guesses),
            "offset": header_offset(src, guesses),
            "deny_share": F.deny_share(src.records, guesses), "tools": F.tool_agents(src.records, guesses)}
    if src.shape in ("text", "apache_error") and src.texts:
        info["templates"], info["n_templates"] = F.templates(src.texts)
        info["indicators"] = F.text_indicators(src.texts)
    return info


# --- the report -------------------------------------------------------------------------------------------------
def human_bytes(n: Optional[int]) -> str:
    if n is None:
        return ""
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:,} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def describe(src: Source) -> str:
    shape = SHAPE_TEXT.get(src.shape, src.shape)
    if src.shape == "csv":
        shape += f" ({DELIM_TEXT.get(src.delimiter, src.delimiter)}, " + \
                 ("a header row)" if src.has_header_row else "no header: columns guessed from their values)")
    if src.syslog:
        shape += f" behind {SYSLOG_TEXT[src.syslog]}"
    return shape


def _files_text(files: list[Path]) -> str:
    names = sorted({f.name for f in files})
    return ", ".join(names[:4]) + (f" and {len(names) - 4} more" if len(names) > 4 else "")


def report(infos: list[dict], out=None, colours: Optional[dict] = None, top: int = 15) -> None:
    """Each source in full, the most lines first; past the top, a line each (a Linux host's syslog has dozens of
    programs)."""
    c = colours or {}
    acc, strong, reset = c.get("accent", ""), c.get("strong", ""), c.get("reset", "")
    w = (out or sys.stdout).write
    rest = infos[top:] if top else []
    for info in infos[:top] if top else infos:
        src, guesses, time = info["source"], info["guesses"], info["time"]
        w(f"\n{acc}== {src.key}{reset}  {describe(src)}\n")
        size = sum(f.stat().st_size for f in src.files if f.exists())
        w(f"   {src.lines:,} lines read from {len(src.files)} file(s), {human_bytes(size)}: {_files_text(src.files)}\n")
        if src.hosts:
            hosts = ", ".join(f"{h} ({n:,})" for h, n in src.hosts.most_common(5))
            more = f" and {len(src.hosts) - 5} more" if len(src.hosts) > 5 else ""
            w(f"   Sent by: {hosts}{more}\n")
        if src.profile_path:
            w(f"   Profile: {src.profile_path} (its answers used)\n")
        if info.get("case_senders"):
            w(f"   Sent by a host of this case: {', '.join(info['case_senders'])}. Its lines stay in the Network host; "
              "that system's own log files go to its host with --host.\n")
        if time.get("field"):
            zone = time.get("zone") or ("UTC" if time.get("utc") else
                                        "none: give the device's time zone" if time.get("needs_zone") else "in the value")
            year = "; no year: set year in the profile (a copied file's date isn't the log's)" \
                if time.get("no_year") else ""
            w(f"   Time: {time['field']}, {time['format']}; zone {zone}{year}\n")
        else:
            w("   Time: no time field found\n")
        if src.shape != "text" or any(g.std for g in guesses if not g.name.startswith("syslog.")):
            w(f"   {strong}Fields{reset} (field, standard field, how decided, share filled, examples):\n")
            shown = [g for g in guesses if g.filled >= RARE]
            rare = [g for g in guesses if g not in shown]
            width = min(max((len(g.name) for g in shown), default=10), 32)
            for g in shown:
                std = g.std or "-"
                ex = ", ".join(g.examples)
                if g.largest is not None and (g.std or "").endswith("bytes"):
                    ex = f"largest {human_bytes(g.largest)}, 99% under {human_bytes(g.p99)}; {ex}"
                elif g.largest is not None and g.note.startswith("a large count"):
                    ex = f"largest {g.largest:,}; {ex}"
                note = f"  ({g.note})" if g.note else ""
                w(f"     {g.name[:32]:<{width}}  {std:<28} {g.how or '-':<10} {g.filled:>5.0%}  {ex[:70]}{note}\n")
            if rare:
                names = ", ".join(g.name for g in rare[:12]) + (f" and {len(rare) - 12} more" if len(rare) > 12 else "")
                w(f"     ({len(rare)} more in under {RARE:.0%} of the records: {names})\n")
        if info.get("offset"):
            w(f"   {info['offset']}\n")
        if info.get("templates"):
            w(f"   {strong}Kinds of message{reset} (top {len(info['templates'])} of {info['n_templates']}):\n")
            for n, t, _ in info["templates"]:
                w(f"     {n:>6,}  {t[:110]}\n")
            ind = info["indicators"]
            if ind["ips"]:
                top = ", ".join(f"{ip} ({n:,})" for ip, n in ind["ips"].most_common(5))
                w(f"   Addresses in the text: {len(ind['ips']):,} different: {top}\n")
            if ind["users"]:
                top = ", ".join(f"{u} ({n:,})" for u, n in ind["users"].most_common(5))
                w(f"   User names in the text: {len(ind['users']):,} different: {top}\n")
        if info.get("tools"):
            top = ", ".join(f"{u} ({n:,})" for u, n in info["tools"].most_common(4))
            w(f"   Tools' user agents in the sample: {top}\n")
        if info.get("deny_share") is not None:
            w(f"   Denied, dropped or reset: {info['deny_share']:.0%} of the sample\n")
        can = [t for t, ok, _ in info["answers"] if ok]
        w(f"   {strong}Can answer{reset}: {', '.join(can) if can else 'nothing yet by field'}"
          f"{' (the text still gives its addresses)' if not can and info.get('indicators', {}).get('ips') else ''}\n")
        if info.get("saved"):
            w(f"   Profile saved: {info['saved']}\n")
    if rest:
        w(f"\n{acc}== {len(rest)} more{reset} (--top 0 shows them in full)\n")
        for info in rest:
            src = info["source"]
            w(f"   {src.key}: {src.lines:,} lines, {describe(src)}\n")


def as_json(infos: list[dict]) -> list[dict]:
    out = []
    for info in infos:
        src = info["source"]
        out.append({
            "group": src.key, "shape": src.shape, "syslog": src.syslog, "delimiter": src.delimiter,
            "header": src.header, "header_row": src.has_header_row, "lines": src.lines,
            "files": [str(f) for f in src.files], "hosts": dict(src.hosts.most_common(20)),
            "time": info["time"], "profile": str(src.profile_path) if src.profile_path else None,
            "saved": str(info["saved"]) if info.get("saved") else None,
            "case_senders": info.get("case_senders", []),
            "fields": [{"name": g.name, "standard": g.std, "how": g.how, "kind": g.kind, "filled": round(g.filled, 3),
                        "distinct": g.distinct, "examples": g.examples, "largest": g.largest, "p99": g.p99,
                        "note": g.note} for g in info["guesses"]],
            "answers": [{"question": t, "yes": ok, "detail": d} for t, ok, d in info["answers"]],
            "deny_share": info["deny_share"], "tool_agents": dict(info["tools"].most_common(20)),
            "templates": [{"lines": n, "template": t, "example": e} for n, t, e in info.get("templates", [])],
        })
    return out


def is_host_dir(d: Path) -> bool:
    """A case's host folder: a Triage-Timestamp file, Normalized/ or a DuckDB file (theramin's host_folder_name)."""
    return d.is_dir() and (any(d.glob("Triage-Timestamp-*")) or (d / "Normalized").is_dir() or any(d.glob("*.duckdb")))


def case_hosts(case: Path) -> list[str]:
    return sorted(d.name for d in case.iterdir() if is_host_dir(d)) if case and case.is_dir() else []


def host_folder(case: Path, name: Optional[str]) -> Path:
    """Where a case's logs go: the Network pseudo host, or (--host) the case's host folder of that name whatever
    its letter case (testfs01 -> TESTFS01), else a new folder of the name as given."""
    if not name or name.lower() == NETWORK_HOST.lower():
        return case / NETWORK_HOST
    for d in sorted(case.iterdir()) if case.is_dir() else []:
        if d.name.lower() == name.lower() and is_host_dir(d):
            return d
    return case / name


def host_name_problem(name: Optional[str]) -> Optional[str]:
    if name is not None and (not name or re.search(r"[/\\\s]", name) or name in (".", "..")):
        return f"{name!r}: a host name without spaces, / or \\"
    return None


def profiles_folder(case: Optional[Path], save: Optional[Path], host: Optional[str] = None) -> Optional[Path]:
    if save:
        return save
    if case:
        return host_folder(case, host) / PROFILES_DIR
    return None


def case_problem(case: Path) -> Optional[str]:
    """Why a folder can't take a Network pseudo host: missing, or a host folder rather than a case."""
    if not case.is_dir():
        return f"{case} is not a folder"
    try:
        from theramin_core.core.postprocess import is_host_folder
    except ImportError:  # a standalone copy
        return None
    if is_host_folder(case):
        return f"{case} is a host folder: give the case folder that holds it"
    return None


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="th_log_profile.py", description=__doc__.split("\n\n")[1].strip(),
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", type=Path, help="log files or folders (read recursively)")
    ap.add_argument("--case", type=Path, help="a case folder: profiles are saved to and reused from its Network "
                    "pseudo host (<case>/Network/Logs/profiles)")
    ap.add_argument("--host", help="with --case: the case's host whose own logs these are (its folder, letter case "
                    "aside; a new one when there's none), in place of the Network host")
    ap.add_argument("--save", type=Path, help="a folder to save and reuse profiles in, in place of --case's")
    ap.add_argument("--no-save", action="store_true", help="reuse profiles but save no new ones")
    ap.add_argument("--sample", type=int, default=S.SAMPLE_LINES, help="lines read from the start of each file")
    ap.add_argument("--top", type=int, default=15, help="sources shown in full (0: all)")
    ap.add_argument("--json", action="store_true", help="the report as JSON")
    ap.add_argument("--progress", action="store_true", help="show the file being read")
    args = ap.parse_args(argv)

    missing = [str(p) for p in args.paths if not p.exists()]
    if missing:
        print(f"ERROR: not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    if args.case:
        problem = case_problem(args.case) or host_name_problem(args.host)
        if problem:
            print(f"ERROR: {problem}", file=sys.stderr)
            return 2
    folder = profiles_folder(args.case, args.save, args.host)

    def progress(i, n, f):
        print(f"\rreading {i}/{n}: {f.name[:60]:<60}", end="", file=sys.stderr, flush=True)

    sources, problems = collect(args.paths, args.sample, progress if args.progress else None)
    if args.progress:
        print("", file=sys.stderr)
    profiles = load_profiles(folder)
    infos = [read_source(s, profiles) for s in sources]
    if args.case and host_folder(args.case, args.host).name == NETWORK_HOST:
        note_case_senders(infos, case_hosts(args.case))
    if folder and not args.no_save:
        for info in infos:
            if info["source"].profile_path is None:
                info["saved"] = save_profile(folder, info["source"], info["guesses"], info["time"])
    if args.json:
        json.dump({"sources": as_json(infos), "problems": problems}, sys.stdout, indent=1, default=str)
        print()
    else:
        colours = None
        try:
            from theramin_core.core import term_colour
            colours = term_colour.palette(sys.stdout)
        except ImportError:
            pass
        if not sources:
            print("No logs found." + (" " + "; ".join(problems) if problems else ""))
        report(infos, colours=colours, top=args.top)
        for p in problems:
            print(f"WARNING: {p}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
