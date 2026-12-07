#!/usr/bin/env python3
r"""
case_query.py
==============
The case summary's pivots, run on a case's DuckDB files by a small page on
this machine, installed as /opt/venv/bin/th_case_query.py:

    th_case_query.py /cases/MYCASE [--port 8765]    # then open http://127.0.0.1:8765/
    th_case_query.py /cases/MYCASE --bind 0.0.0.0   # from other systems: http://<this machine>:8765/

  /                                         the case's case_summary.html, its pivots and links pointed at this
                                            server (/summary/N: each summary; the query page when there's none)
  /query                                    the pivots' forms and the case's hosts and DuckDB files
  /jsonl?file=F&dir=D&q=TEXT                the case's .jsonl files: listed, opened page by page and searched as
                                            text (jsonl_browse.py)
  /reference/                               the local copy of the dfir-scripts reference (windows-forensic-reference.com,
                                            dfir_reference.py)

  /time?host=H&t=2024-01-01T10:00:00Z&w=5   alerts (Hayabusa, Sigma) and EVTX events within w minutes of t
  /records?host=H&t=...&w=5                 every record within w minutes of t
  /file?host=H&path=users\x\a.exe           the Windows volume's $MFT entries at the path (full_path or a hard
                                            link), the USN records of those files, and USN records by its name
  /record?doc_id=D                          one record as JSON (the summary's Ask panel cites them)
  /search?q=TEXT&f=field:value&from=&to=    every record containing the text (all words; "exact text"; -exclude; OR; ( )),
                                            with field counts, a histogram and CSV -- from ClickHouse
                                            (clickhouse_search.py), on when it answers (--clickhouse, --no-clickhouse)

With --llm, the summary's Ask panel answers questions about the case with an LLM using case_mcp.py's read-only
tools (case_ask.py): POST /ask {"question", "conversation"?, "host"?}, GET /ask/status, /ask/<conversation>/<n>.

Links between these pages are relative, so the case server serves the same pages at /cases/<name>/.
Only the fixed queries in PIVOT_SQL run, with bound parameters; case_report.py
puts the same SQL in the summary for "Copy SQL" (values filled in there).
Each request opens its database read-only and closes it, so theramin can
rebuild the file while this runs. Listens on 127.0.0.1 unless --bind says
otherwise. Listening beyond this machine needs a login: a token made at each start (or --token / the
TH_CASE_QUERY_TOKEN environment variable), printed in the link to open first (/?token=...), which sets a cookie;
scripts send it as "Authorization: Bearer <token>". --no-token turns it off (anyone who can reach the port reads
the case).
Answers only requests addressed to this machine's own names and addresses
(--name adds more), so no other site can read it through a DNS name pointed
here.
"""
from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import hmac
import html
import json
import os
import secrets
import re
import socket
import struct
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, parse_qsl, quote, unquote, urlencode, urlsplit

try:
    from theramin_core.core import brand, dfir_reference
except ImportError:  # a standalone copy (th_case_query.py), th_brand.py beside it
    import th_brand as brand
    try:
        import th_dfir_reference as dfir_reference
    except ImportError:
        dfir_reference = None

try:
    import duckdb
except ImportError:  # the page says so
    duckdb = None
try:
    from theramin_core.core.resources import limit_duckdb
except ImportError:  # a standalone copy: DuckDB's own memory default
    def limit_duckdb(con) -> None:
        return None
try:
    from theramin_core.core import term_colour
except ImportError:  # a standalone copy: plain messages
    term_colour = None

DEFAULT_PORT = 8765
SUMMARY = "case_summary.html"
SERVED_MARK = '<meta name="th-case-query" content="1">'  # case_report.py's page then links its pivots here


def served_mark(base: str, links: list[str], home: str = "") -> str:
    """SERVED_MARK telling the page its case's base (relative to the page: ".." at /summary/N, "." at the case's /),
    the server pages to link in its header (search, query, jsonl) and the list of cases (relative to the base)."""
    return (SERVED_MARK[:-1] + f' data-base="{html.escape(base, quote=True)}"'
            f' data-links="{html.escape(" ".join(links), quote=True)}"'
            + (f' data-home="{html.escape(home, quote=True)}"' if home else "") + ">")


# ---- sending a case summary (often 100-250 MB of page data) ----
# Compressed for a browser that takes gzip (about 9x smaller), once per summary file and mark, then kept in memory
# for the next requests (SUMMARY_GZ_KEEP entries); an ETag lets a browser that has it already get 304 Not Modified.
# Otherwise streamed from the file. Either way the file is read in chunks, never held whole as text.
SUMMARY_CHUNK = 8 * 2**20
# the playbook page's tab for a leads run's incidents: the case summary calls them activity clusters
PLAYBOOK_TAB = {"incidents": "activity clusters"}
SUMMARY_GZ_KEEP = 8
_summary_gz: dict = {}            # key -> gzip bytes, oldest first
_summary_gz_lock = threading.Lock()
_summary_servable: dict = {}      # (path, mtime_ns, size) -> bool


# The current page: a summary is sent with its own data in this server's page (template, styles, script), so a page
# fixed or extended since the summary was written works at once; the file itself is untouched and still opens on
# its own. ?original=1 sends the file as it was written (the page links to it when one of its parts can't be drawn
# from older data).
_DATA_OPEN = b'<script type="application/json" id="case-data">'
SUMMARY_HEAD = 4 * 2**20          # the page's head (its styles) before the data: well under this
_summary_layout: dict = {}        # (path, mtime_ns, size) -> (title, data start, data end) or None


@functools.lru_cache(maxsize=1)
def current_page() -> tuple[str, str, str]:
    """(the page before its data, with __TITLE__; after it; a hash of the whole) from case_report's page/."""
    from theramin_core.core.case_report.build import PAGE
    before, after = PAGE.split("__DATA__", 1)
    return before, after, hashlib.sha256(PAGE.encode("utf-8")).hexdigest()[:16]


def summary_layout(path: Path) -> Optional[tuple[str, int, int]]:
    """(its <title> text, where its data starts and ends) in a summary file, remembered per file version; None for a
    file that isn't laid out as render_html writes it (sent as it is)."""
    st = path.stat()
    key = (str(path), st.st_mtime_ns, st.st_size)
    if key not in _summary_layout:
        found = None
        with open(path, "rb") as f:
            first = f.read(SUMMARY_HEAD)
            t0, t1, d0 = first.find(b"<title>"), first.find(b"</title>"), first.find(_DATA_OPEN)
            if -1 < t0 < t1 and d0 > -1:
                start = d0 + len(_DATA_OPEN)
                # the data is JSON with every "</" written "<\/": the first </script> after it ends it
                pos, buf, base = -1, first[start:], start
                while True:
                    pos = buf.find(b"</script>")
                    if pos > -1:
                        found = (first[t0 + 7:t1].decode("utf-8", "replace"), start, base + pos)
                        break
                    chunk = f.read(SUMMARY_CHUNK)
                    if not chunk:
                        break
                    base += len(buf) - 8
                    buf = buf[-8:] + chunk
        _summary_layout[key] = found
    return _summary_layout[key]


def summary_key(path: Path, mark: str, fresh: bool = True) -> tuple:
    st = path.stat()
    page = current_page()[2] if fresh and summary_layout(path) else ""
    return (str(path), st.st_mtime_ns, st.st_size, mark, page)


def _fresh_head(path: Path, mark: str) -> tuple[bytes, bytes, int, int]:
    title, start, end = summary_layout(path)
    before, after, _ = current_page()
    head = before.replace("__TITLE__", title, 1).replace("<head>", "<head>" + mark, 1)
    return head.encode("utf-8"), after.encode("utf-8"), start, end


def summary_length(path: Path, mark: str, fresh: bool = True) -> int:
    if fresh and summary_layout(path):
        head, tail, start, end = _fresh_head(path, mark)
        return len(head) + end - start + len(tail)
    with open(path, "rb") as f:
        first = f.read(SUMMARY_CHUNK)
    return path.stat().st_size + (len(mark.encode("utf-8")) if b"<head>" in first else 0)


def summary_etag(key: tuple, gz: bool) -> str:
    return '"' + hashlib.sha256(repr(key).encode("utf-8", "surrogateescape")).hexdigest()[:24] + ('-gz"' if gz else '"')


def summary_chunks(path: Path, mark: str, fresh: bool = True):
    """The summary in chunks: its data in the current page (fresh, current_page), else the file's own bytes with the
    mark put after its first <head> (in the first chunk, where every summary has it; a file without one is sent as
    it is)."""
    if fresh and summary_layout(path):
        head, tail, start, end = _fresh_head(path, mark)
        yield head
        with open(path, "rb") as f:
            f.seek(start)
            left = end - start
            while left > 0:
                chunk = f.read(min(SUMMARY_CHUNK, left))
                if not chunk:
                    break
                left -= len(chunk)
                yield chunk
        yield tail
        return
    with open(path, "rb") as f:
        first = f.read(SUMMARY_CHUNK)
        yield first.replace(b"<head>", b"<head>" + mark.encode("utf-8"), 1)
        while True:
            chunk = f.read(SUMMARY_CHUNK)
            if not chunk:
                return
            yield chunk


def summary_gzip(path: Path, mark: str, fresh: bool = True) -> tuple[tuple, bytes]:
    """(its key, the marked summary gzip-compressed): made once per file version, mark and page, kept for the next."""
    import zlib
    key = summary_key(path, mark, fresh)
    with _summary_gz_lock:
        got = _summary_gz.pop(key, None)
        if got is not None:
            _summary_gz[key] = got          # the newest again
            return key, got
    c = zlib.compressobj(6, zlib.DEFLATED, 31)     # 31: a gzip header and trailer
    data = b"".join([*(c.compress(chunk) for chunk in summary_chunks(path, mark, fresh)), c.flush()])
    with _summary_gz_lock:
        for old in [k for k in _summary_gz if k[0] == key[0] and k != key and k[1:3] != key[1:3]]:
            del _summary_gz[old]            # an older version of this file
        _summary_gz[key] = data
        while len(_summary_gz) > SUMMARY_GZ_KEEP:
            del _summary_gz[next(iter(_summary_gz))]
    return key, data


def summary_servable(path: Path) -> bool:
    """A summary written to be served here (its script reads the served mark's base), remembered per file version."""
    st = path.stat()
    key = (str(path), st.st_mtime_ns, st.st_size)
    if key not in _summary_servable:
        found, tail = False, b""
        with open(path, "rb") as f:
            while not found:
                chunk = f.read(SUMMARY_CHUNK)
                if not chunk:
                    break
                found = b"SERVED_META.dataset.base" in tail + chunk
                tail = chunk[-64:]
        _summary_servable[key] = found
    return _summary_servable[key]


ROW_LIMIT = 2000
DEFAULT_WINDOW = 5  # minutes either side

_HOST = "coalesce(computer_name, $fallback) = $host"
_WINDOW = "timestamp_utc between cast($start as timestamp) and cast($end as timestamp)"
# The Windows volume's records: other volumes' $MFT and USN carry data.volume ("D:"), and their entry numbers and
# file references are their own.
_SYSTEM_VOLUME = "json_extract_string(data['volume'], '$') is null"
_MFT_AT_PATH = (
    "select try_cast(json_extract_string(data['entry_id'], '$') as bigint) as entry, "
    "try_cast(json_extract_string(data['sequence'], '$') as bigint) as sequence, "
    "json_extract_string(data['is_deleted'], '$') = 'true' as deleted, "
    "try_cast(json_extract_string(data['file_size'], '$') as bigint) as size, "
    "json_extract_string(data['si_created'], '$') as si_created, json_extract_string(data['si_modified'], '$') as si_modified, "
    "json_extract_string(data['fn_created'], '$') as fn_created, json_extract_string(data['fn_modified'], '$') as fn_modified, "
    "json_extract_string(data['full_path'], '$') as full_path, data['hard_links'] as hard_links "
    f"from records where artifact_type = 'mft_entry' and {_HOST} and {_SYSTEM_VOLUME} "
    "and json_extract_string(data['extension_of'], '$') is null and json_extract_string(data['si_created'], '$') is not null "
    "and (lower(replace(json_extract_string(data['full_path'], '$'), '/', '\\')) = $path "
    "or list_contains(list_transform(json_extract_string(data['hard_links'], '$[*]'), l -> lower(replace(l, '/', '\\'))), $path))"
)
_USN_COLUMNS = (
    "timestamp_utc as time, try_cast(json_extract_string(data['usn'], '$') as bigint) as usn, "
    "json_extract_string(data['filename'], '$') as filename, json_extract_string(data['reason'], '$') as reason, "
    "try_cast(json_extract_string(data['mft_entry_number'], '$') as bigint) as entry, "
    "try_cast(json_extract_string(data['mft_sequence_number'], '$') as bigint) as sequence, "
    "try_cast(json_extract_string(data['parent_mft_entry_number'], '$') as bigint) as parent_entry, "
    "try_cast(json_extract_string(data['parent_mft_sequence_number'], '$') as bigint) as parent_sequence, "
    "json_extract_string(data['full_path'], '$') as full_path"
)

# One query each; $name is a bound parameter. No ";" (the query tab refuses one) and no "$" before a letter
# except a parameter (the JSON paths are '$', '$.x', '$[*]').
PIVOT_SQL = {
    "alerts": {
        "label": "Alerts (Hayabusa)",
        # As case_report.py's detections: Hayabusa's alerts, each field from its own record in data.
        "sql": (
            "select timestamp_utc as time, 'hayabusa' as source, lower(json_extract_string(data['Level'], '$')) as level, "
            "json_extract_string(data['RuleTitle'], '$') as rule, json_extract_string(data['Channel'], '$') as channel, "
            "json_extract_string(data['EventID'], '$') as event_id, json_extract_string(data['RecordID'], '$') as record_id, "
            "coalesce(data['AllFieldInfo'], data['Details']) as details "
            f"from records where parser = 'hayabusa' and {_HOST} and {_WINDOW} "
            "order by time, record_id"
        ),
    },
    "evtx": {
        "label": "EVTX events",
        "sql": (
            "select timestamp_utc as time, json_extract_string(ecs_winlog, '$.channel') as channel, "
            "json_extract_string(ecs_winlog, '$.event_id') as event_id, json_extract_string(ecs_winlog, '$.provider_name') as provider, "
            "try_cast(json_extract_string(ecs_winlog, '$.record_id') as bigint) as record_id, message, data['event'] as details "
            f"from records where parser = 'evtx' and {_HOST} and {_WINDOW} order by time, channel, record_id"
        ),
    },
    "records": {
        "label": "Every record",
        "sql": (
            "select timestamp_utc as time, artifact_type, timestamp_desc, message, \"user\", source_path, data as details "
            f"from records where {_HOST} and {_WINDOW} order by time, artifact_type"
        ),
    },
    "mft": {
        "label": "$MFT entries at the path",
        "sql": f"{_MFT_AT_PATH} order by deleted, entry",
    },
    "usn": {
        "label": "USN records of the files at the path",
        # The files: the $MFT's at the path (a deleted entry's sequence is one more than its file's: NTFS raises it
        # when the record is freed) and those USN saw at it (deleted, renamed, entry reused); then every USN record of
        # each, under any name. Built once, then joined (an EXISTS subquery was 20x slower).
        "sql": (
            f"with f as materialized (select entry, case when deleted then sequence - 1 else sequence end as sequence "
            f"from ({_MFT_AT_PATH}) "
            "union select try_cast(json_extract_string(data['mft_entry_number'], '$') as bigint), "
            "try_cast(json_extract_string(data['mft_sequence_number'], '$') as bigint) "
            f"from records where artifact_type = 'usnjrnl_record' and {_HOST} and {_SYSTEM_VOLUME} "
            "and lower(replace(json_extract_string(data['full_path'], '$'), '/', '\\')) = $path) "
            f"select {_USN_COLUMNS.replace('data[', 'u.data[').replace('timestamp_utc', 'u.timestamp_utc')} from records u "
            "join f on f.entry = try_cast(json_extract_string(u.data['mft_entry_number'], '$') as bigint) "
            "and f.sequence = try_cast(json_extract_string(u.data['mft_sequence_number'], '$') as bigint) "
            "where u.artifact_type = 'usnjrnl_record' and coalesce(u.computer_name, $fallback) = $host "
            f"and {_SYSTEM_VOLUME.replace('data[', 'u.data[')} order by usn"
        ),
    },
    "usn_name": {
        "label": "USN records by file name (any folder)",
        "sql": (
            f"select {_USN_COLUMNS} from records where artifact_type = 'usnjrnl_record' and {_HOST} and {_SYSTEM_VOLUME} "
            "and lower(json_extract_string(data['filename'], '$')) = $name order by usn"
        ),
    },
}
PAGES = {"time": ["alerts", "evtx"], "records": ["records"], "file": ["mft", "usn", "usn_name"]}
_PARAM = re.compile(r"\$([a-z_]+)\b")


def sql_params(kind: str) -> list[str]:
    return list(dict.fromkeys(_PARAM.findall(PIVOT_SQL[kind]["sql"])))


def find_databases(paths: list[Path]) -> list[Path]:
    """The same files case_report.py reads: .duckdb files given, or those in a case folder and its host folders."""
    found: list[Path] = []
    for p in paths:
        if p.is_file() and p.suffix == ".duckdb":
            found.append(p)
        elif p.is_dir():
            found += sorted(p.glob("*.duckdb")) + sorted(p.glob("*/*.duckdb"))
    return list({f.resolve(): f for f in found}.values())


def find_summaries(paths: list[Path]) -> list[Path]:
    """The case_summary.html of each case folder given, or of the case a host folder or .duckdb file is in."""
    found = []
    for p in paths:
        for d in ([p, p.parent] if p.is_dir() else [p.parent]):
            if (d / SUMMARY).is_file():
                found.append(d / SUMMARY)
                break
    return list({f.resolve(): f for f in found}.values())


def local_names(bind: str) -> set[str]:
    """The names and addresses a browser can use for this machine when listening on bind."""
    names = {"127.0.0.1", "localhost"}
    if bind in names:
        return names
    if bind not in ("0.0.0.0", ""):
        return names | {bind.lower()}
    names |= {socket.gethostname().lower(), socket.getfqdn().lower()}
    try:
        names |= {a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    except OSError:
        pass
    try:  # every interface's IPv4 address (Linux)
        import fcntl
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for _, ifname in socket.if_nameindex():
                try:
                    names.add(socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", ifname[:15].encode()))[20:24]))
                except OSError:
                    pass  # no IPv4 address
    except (ImportError, OSError):
        pass
    return names


def host_databases(dbs: list[Path]) -> tuple[dict[str, Path], list[str]]:
    """{host: database}, problems. A host in several files is read from the most recently written (as the summary)."""
    found: dict[str, tuple[float, Path]] = {}
    problems = []
    for db in dbs:
        try:
            con = duckdb.connect(str(db), read_only=True)
            limit_duckdb(con)
        except Exception as exc:  # noqa: BLE001 -- locked by a writer, not a DuckDB file, ...
            problems.append(f"{db}: {type(exc).__name__}: {exc}")
            continue
        try:
            names = [r[0] for r in con.execute("select distinct coalesce(computer_name, ?) from records", [db.parent.name]).fetchall()]
        except Exception as exc:  # noqa: BLE001
            problems.append(f"{db}: {type(exc).__name__}: {exc}")
            continue
        finally:
            con.close()
        mtime = db.stat().st_mtime
        for name in names:
            if name and (name not in found or mtime > found[name][0]):
                found[name] = (mtime, db)
    return {name: db for name, (_, db) in sorted(found.items())}, problems


def file_key(path: str) -> str:
    """A path as the $MFT names it: lowercase, backslashes, no drive or leading backslash (users\\x\\a.exe)."""
    p = path.strip().strip('"').replace("/", "\\").lower()
    p = re.sub(r"^(?:\\\\[?.]\\)?[a-z]:", "", p)
    return p.lstrip("\\")


def parse_time(value: str) -> Optional[datetime]:
    """A UTC time from the summary (2024-01-01T10:00:00Z, with or without fractions or the Z), naive UTC."""
    if not value:
        return None
    try:
        t = datetime.fromisoformat(value.strip().replace(" ", "T").replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.astimezone(timezone.utc).replace(tzinfo=None) if t.tzinfo else t


def time_field(name: str, label: str, value: str, required: bool = False) -> str:
    """A From/To field as the case summary's time window has them: the browser's date and time picker, read as UTC,
    to the second (a link's time, 2020-09-19T03:25:44Z or with fractions, filled in as the picker takes it). A value
    that isn't a time stays as typed, in a text field, so it can be corrected."""
    t = parse_time(value)
    req = " required" if required else ""
    if value and t is None:
        return f"<label>{label}<input name='{name}' size='20' value='{html.escape(value, quote=True)}'{req}></label>"
    shown = t.strftime("%Y-%m-%dT%H:%M:%S") if t else ""
    return f"<label>{label}<input type='datetime-local' step='1' name='{name}' value='{shown}'{req}></label>"


def run_pivot(db: Path, kind: str, values: dict) -> tuple[list[str], list[tuple], bool]:
    """(columns, up to ROW_LIMIT rows, more rows exist)."""
    con = duckdb.connect(str(db), read_only=True)
    try:
        limit_duckdb(con)
        cur = con.execute(PIVOT_SQL[kind]["sql"], {k: values[k] for k in sql_params(kind)})
        columns = [d[0] for d in cur.description]
        rows = cur.fetchmany(ROW_LIMIT + 1)
    finally:
        con.close()
    return columns, rows[:ROW_LIMIT], len(rows) > ROW_LIMIT


# ---- the page ----

# A search row's "record" link opens the record in a dialog, as the case summary's $MFT records do (fetched from
# /record, shown as text only); without script it opens the JSON itself.
RECORD_JS = """document.addEventListener("click", e => {
  const a = e.target.closest && e.target.closest("a.reclink");
  if (!a || e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0) return;
  e.preventDefault();
  let d = document.getElementById("recdlg");
  if (!d) {
    d = document.createElement("dialog"); d.id = "recdlg"; d.className = "recdlg"; d.setAttribute("aria-label", "Record");
    const bar = document.createElement("div"); bar.className = "recbar";
    const head = document.createElement("div"); head.className = "rechead mono brk";
    const copy = document.createElement("button"); copy.type = "button"; copy.textContent = "Copy JSON";
    const open = document.createElement("a"); open.textContent = "Open as JSON"; open.target = "_blank"; open.rel = "noopener";
    const close = document.createElement("button"); close.type = "button"; close.textContent = "Close";
    const pre = document.createElement("pre"); pre.className = "recjson";
    bar.append(head, copy, open, close); d.append(bar, pre); document.body.append(d);
    close.onclick = () => d.close();
    d.addEventListener("click", ev => { if (ev.target === d) d.close(); });
    copy.onclick = () => {
      const done = ok => { copy.textContent = ok ? "Copied" : "Copy failed"; setTimeout(() => { copy.textContent = "Copy JSON"; }, 1400); };
      const fallback = () => { const ta = document.createElement("textarea"); ta.value = pre.textContent; ta.style.position = "fixed";
        ta.style.left = "-9999px"; document.body.append(ta); ta.select(); let ok = false;
        try { ok = document.execCommand("copy"); } catch (err) { /* refused */ } ta.remove(); return ok; };
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(pre.textContent).then(() => done(true), () => done(fallback()));
      else done(fallback());
    };
  }
  const [head, , open] = d.firstChild.children, pre = d.lastChild;
  head.textContent = a.dataset.title || "Record"; open.href = a.href; pre.textContent = "Loading...";
  if (!d.open) d.showModal();
  fetch(a.href, {credentials: "same-origin"}).then(r => r.json().then(j => [r.ok, j]))
    .then(([ok, j]) => { pre.textContent = ok ? JSON.stringify(j, null, 2) : (j.error || "Not found"); pre.scrollTop = 0; })
    .catch(err => { pre.textContent = "Could not load the record: " + err; });
});"""
RECORD_SCRIPT = f"<script>{RECORD_JS}</script>"

# The File system page's tree: ▸ loads a folder's rows (fs?...&rows=1) under its own and indents them; ▾ removes
# them (and everything opened below them). Rows are built by the server, escaped, as the page's own.
FS_JS = """document.addEventListener("click", e => {
  const b = e.target.closest && e.target.closest("button.fstoggle");
  if (!b || b.disabled) return;
  const tr = b.closest("tr"), depth = +tr.dataset.depth || 0;
  if (b.getAttribute("aria-expanded") === "true") {
    let n = tr.nextElementSibling;
    while (n && (+n.dataset.depth || 0) > depth) { const next = n.nextElementSibling; n.remove(); n = next; }
    b.setAttribute("aria-expanded", "false"); b.textContent = "\u25B8"; return;
  }
  b.disabled = true; b.textContent = "\u2026";
  fetch(b.dataset.src, {credentials: "same-origin"}).then(r => r.ok ? r.text() : Promise.reject(r.status)).then(html => {
    const t = document.createElement("template"); t.innerHTML = "<table><tbody>" + html + "</tbody></table>";
    tr.after(...t.content.querySelectorAll("tbody > tr"));
    b.setAttribute("aria-expanded", "true"); b.textContent = "\u25BE"; b.disabled = false;
  }).catch(err => { b.textContent = "!"; b.title = "Not loaded (" + err + "): reload the page"; b.disabled = false; });
});"""
FS_SCRIPT = f"<script>{FS_JS}</script>"

# Resizable columns (the saved queries' results): a grip on each header's right edge; the first drag fixes every
# column at its width, then the dragged one follows the pointer. Widths are kept per query in this browser
# (localStorage "theramin-cols:<query>"); a double-click on a grip goes back to the automatic widths.
# Sorting (the user, 2026-11-18): a click on a header (not its grip) sorts the rows by that column, ascending, then
# descending, then back to the query's own order. A cell's data-n (numbers, written by _query_cell) sorts as a number,
# anything else as text with digit runs compared as numbers; empty cells always last. Only the rows on the page.
# A table with data-sort="server" (the record search: its headers are links that sort in ClickHouse) keeps the grips
# and leaves sorting to those links.
RESIZE_JS = """(() => {
  for (const table of document.querySelectorAll("table.resizable")) {
    const ths = [...table.querySelectorAll("thead th")], key = "theramin-cols:" + (table.dataset.key || "");
    const serverSort = table.dataset.sort === "server";
    const fix = widths => {
      ths.forEach((th, i) => { th.style.width = widths[i] + "px"; });
      table.style.width = widths.reduce((a, b) => a + b, 0) + "px"; table.style.tableLayout = "fixed";
    };
    const save = () => { try { localStorage.setItem(key, JSON.stringify(ths.map(th => parseFloat(th.style.width) || 0))); } catch (e) { /* storage unavailable */ } };
    try {
      const saved = JSON.parse(localStorage.getItem(key) || "null");
      if (Array.isArray(saved) && saved.length === ths.length && saved.every(w => w > 0)) fix(saved);
    } catch (e) { /* storage unavailable */ }
    const body = table.tBodies[0], rows = body ? [...body.rows] : [];
    rows.forEach((tr, i) => { tr.dataset.i = i; });
    const collator = new Intl.Collator(undefined, {numeric: true, sensitivity: "base"});
    const cell = (tr, c) => {
      const td = tr.cells[c];
      if (!td || td.querySelector(":scope > .muted:only-child") && td.textContent.trim() === "\u2014") return null;
      return td.dataset.n !== undefined ? Number(td.dataset.n) : td.textContent.trim();
    };
    let sortCol = -1, sortDir = 0;
    const sortBy = c => {
      sortDir = c === sortCol ? (sortDir + 1) % 3 : 1;
      sortCol = sortDir ? c : -1;
      ths.forEach((x, i) => {
        x.setAttribute("aria-sort", i === sortCol ? (sortDir === 1 ? "ascending" : "descending") : "none");
        const mark = x.querySelector(".sortmark");
        if (mark) mark.textContent = i === sortCol ? (sortDir === 1 ? " \u25b2" : " \u25bc") : "";
      });
      const order = [...rows];
      if (sortDir) order.sort((a, b) => {
        const x = cell(a, c), y = cell(b, c);
        if (x === null || y === null) return x === y ? a.dataset.i - b.dataset.i : x === null ? 1 : -1;
        const d = typeof x === "number" && typeof y === "number" ? x - y : collator.compare(String(x), String(y));
        return (sortDir === 1 ? d : -d) || a.dataset.i - b.dataset.i;
      });
      else order.sort((a, b) => a.dataset.i - b.dataset.i);
      body.append(...order);
    };
    ths.forEach((th, c) => {
      if (!serverSort) {
        const mark = document.createElement("span");
        mark.className = "sortmark";
        th.append(mark);
        th.setAttribute("aria-sort", "none");
        th.title = "Click to sort by this column (again: the other way, a third time: the query's order)";
        th.addEventListener("click", e => { if (!e.target.closest(".colgrip")) sortBy(c); });
      }
      const grip = document.createElement("span");
      grip.className = "colgrip"; grip.title = "Drag to resize this column; double-click to reset the columns";
      th.append(grip);
      grip.addEventListener("pointerdown", e => {
        e.preventDefault();
        if (table.style.tableLayout !== "fixed") fix(ths.map(x => x.getBoundingClientRect().width));
        const x0 = e.clientX, w0 = parseFloat(th.style.width), t0 = parseFloat(table.style.width);
        grip.setPointerCapture(e.pointerId);
        const move = ev => { const w = Math.max(40, w0 + ev.clientX - x0); th.style.width = w + "px"; table.style.width = (t0 + w - w0) + "px"; };
        const up = () => { grip.removeEventListener("pointermove", move); grip.removeEventListener("pointerup", up); save(); };
        grip.addEventListener("pointermove", move); grip.addEventListener("pointerup", up);
      });
      grip.addEventListener("dblclick", () => {
        ths.forEach(x => { x.style.width = ""; }); table.style.width = ""; table.style.tableLayout = "";
        try { localStorage.removeItem(key); } catch (e) { /* storage unavailable */ }
      });
    });
  }
})();"""
RESIZE_SCRIPT = f"<script>{RESIZE_JS}</script>"
RESIZE_SCRIPT_SOURCE = "'sha256-" + base64.b64encode(hashlib.sha256(RESIZE_JS.encode("utf-8")).digest()).decode() + "'"
FS_SCRIPT_SOURCE = "'sha256-" + base64.b64encode(hashlib.sha256(FS_JS.encode("utf-8")).digest()).decode() + "'"
RECORD_SCRIPT_SOURCE = "'sha256-" + base64.b64encode(hashlib.sha256(RECORD_JS.encode("utf-8")).digest()).decode() + "'"

# The keyword lists page: text files read into the list box (nothing is uploaded until Save or Run), and Save /
# Delete as JSON POSTs (the server takes no form posts). Without script, Run and Load still work.
KEYWORDS_JS = """(() => {
  const box = document.getElementById("kwtext"), files = document.getElementById("kwfiles"), msg = document.getElementById("kwmsg");
  const say = (t, bad) => { msg.textContent = t; msg.className = bad ? "warn" : "muted"; };
  if (files) files.addEventListener("change", async () => {
    let added = 0;
    for (const f of files.files) {
      const text = await f.text();
      box.value = (box.value.trim() ? box.value.replace(/\\s*$/, "\\n") : "") + "# from " + f.name + "\\n" + text.replace(/\\r\\n?/g, "\\n");
      added += text.split("\\n").filter(l => l.trim() && !l.trim().startsWith("#")).length;
    }
    say(`${added} line(s) added from ${files.files.length} file(s): Run to search them, Save to keep them.`);
    files.value = "";
  });
  // The lists' versions as this page saw them (keywords.versions): sent with a save or delete, refused (409) when
  // the list changed since -- another analyst, another case server
  const vel = document.getElementById("kwversions");
  const versions = vel ? JSON.parse(vel.dataset.v || "{}") : {case: null, saved: {}};
  const versionOf = body => body.case ? (versions.case || "none") : ((versions.saved || {})[body.name.trim()] || "none");
  const conflict = document.getElementById("kwconflict"), current = document.getElementById("kwcurrent");
  let pending = null;
  const post = async (action, body) => {
    const r = await fetch("keywords/" + action, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    const j = await r.json().catch(() => ({error: r.statusText}));
    if (r.status === 409 && j.conflict) { const e = new Error(j.error); e.conflict = j.conflict; throw e; }
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  };
  const showConflict = (e, body) => {
    say((body.text !== undefined ? "Not saved: " : "Not deleted: ") + e.message, true);
    if (!conflict) return;
    document.getElementById("kwconflictmsg").textContent = e.conflict.current === null
      ? "The list is gone. Save again to make it from your text." : "The saved copy is below. Add its terms to yours, check, and save again.";
    current.value = e.conflict.current || "";
    conflict.hidden = false;
    pending = {body, version: e.conflict.version};
  };
  const remember = (body, version) => { if (body.case) versions.case = version; else versions.saved[body.name.trim()] = version; };
  const name = document.getElementById("kwname");
  const saveTo = async (body) => {
    try { body.version = versionOf(body); const j = await post("save", body); location.href = "keywords?load=" + encodeURIComponent(j.id) + "&saved=1"; }
    catch (e) { if (e.conflict) showConflict(e, body); else say("Not saved: " + e.message, true); }
  };
  const merge = document.getElementById("kwmerge");
  if (merge) merge.addEventListener("click", () => {
    if (!pending) return;
    const have = new Set(box.value.split("\\n").map(l => l.trim().toLowerCase()).filter(l => l && !l.startsWith("#")));
    const add = (current.value || "").split("\\n").map(l => l.trim()).filter(l => l && !l.startsWith("#") && !have.has(l.toLowerCase()));
    if (add.length) box.value = box.value.replace(/\\s*$/, "\\n") + "# from the saved copy\\n" + add.join("\\n") + "\\n";
    remember(pending.body, pending.version);
    conflict.hidden = true;
    say(`${add.length} term(s) from the saved copy added. Check the list, then save again.`);
  });
  const save = document.getElementById("kwsave"), saveCase = document.getElementById("kwsavecase");
  if (save) save.addEventListener("click", () => saveTo({name: name.value, text: box.value}));
  if (saveCase) saveCase.addEventListener("click", () => saveTo({case: true, text: box.value}));
  const del = document.getElementById("kwdelete");
  if (del) del.addEventListener("click", async () => {
    if (del.dataset.armed !== "1") { del.dataset.armed = "1"; del.textContent = "Click again to delete " + del.dataset.label; return; }
    const body = del.dataset.case ? {case: true} : {name: del.dataset.name};
    try { body.version = versionOf(body); await post("delete", body); location.href = "keywords"; }
    catch (e) {
      if (e.conflict) { remember(body, e.conflict.version); del.dataset.armed = ""; del.textContent = "Delete " + del.dataset.label; }
      if (e.conflict) showConflict(e, body); else say("Not deleted: " + e.message, true);
    }
  });
})();"""
KEYWORDS_SCRIPT = f"<script>{KEYWORDS_JS}</script>"
KEYWORDS_SCRIPT_SOURCE = "'sha256-" + base64.b64encode(hashlib.sha256(KEYWORDS_JS.encode("utf-8")).digest()).decode() + "'"

_STYLE = brand.THEME_CSS + """
body{margin:0;font:14px/1.5 var(--sans)}
header{position:sticky;top:0;z-index:5;padding:10px 20px;background:var(--head-bg);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
header nav{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font:12px var(--mono);min-width:0}
header nav a{color:var(--accent);text-decoration:none;font-weight:700}
header nav a:hover{text-decoration:underline}
header nav .where{color:var(--muted);overflow-wrap:anywhere}
main{position:relative;z-index:1;padding:18px 20px;max-width:100%}
h1{font:800 22px/1.2 var(--display);letter-spacing:-.02em;color:var(--strong);margin:0 0 6px}
h2{font:700 11px/1.4 var(--mono);text-transform:uppercase;letter-spacing:.12em;color:var(--accent);margin:24px 0 8px}
form{display:flex;flex-wrap:wrap;gap:8px;align-items:end;margin:10px 0}
label{display:flex;flex-direction:column;font:600 10px/1.6 var(--mono);text-transform:uppercase;letter-spacing:.08em;color:var(--muted);gap:3px}
input,select,button{font:13px var(--sans);padding:5px 9px;border:1px solid var(--line);border-radius:4px;background:var(--panel);color:var(--ink);
text-transform:none;letter-spacing:0}
label{max-width:100%;min-width:0}input,select{max-width:100%;box-sizing:border-box}
input:focus,select:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
button{cursor:pointer;background:var(--accent);border-color:var(--accent);color:var(--on-accent);font-weight:600}
button.theme-toggle{font-weight:400}
.muted{color:var(--muted)}.warn{color:var(--warn)}
.scroll{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:6px}
table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{padding:5px 9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{position:sticky;top:0;background:var(--panel2);white-space:nowrap;font:600 11px/1.5 var(--mono);text-transform:uppercase;
letter-spacing:.05em;color:var(--muted)}
tbody tr:hover td,tr:hover td{background:var(--row-hover)}
td{overflow-wrap:anywhere;max-width:520px}td.nw{white-space:nowrap;font-family:var(--mono);font-size:12px}
td a,form a{color:var(--accent)}form a{align-self:center;font-weight:600;text-decoration:none}
details pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:320px;overflow:auto;margin:4px 0 0;font:11.5px/1.5 var(--mono)}
code{font-family:var(--mono);font-size:12px;background:var(--chip);border:1px solid var(--line);padding:0 4px;border-radius:3px}
span.nw{white-space:nowrap}
.cftabs{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:0 0 12px;font:12px var(--mono)}
.cftabs a{padding:4px 12px;border:1px solid var(--line);border-radius:999px;color:var(--accent);text-decoration:none;font-weight:700}
.cftabs a.on{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
.cfwhat{margin:0 0 10px;padding:8px 12px;border-left:3px solid var(--accent);background:var(--panel);border-radius:0 6px 6px 0}
.panes{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,380px),1fr));gap:16px;margin:12px 0}
.pane{min-width:0;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:4px 16px 12px}
.pane h2{font-size:13px;margin-top:12px}.pane ul{margin:6px 0;padding-left:18px}
code.val{display:block;white-space:pre-wrap;overflow-wrap:anywhere;max-height:180px;overflow:auto;background:none;border:0;padding:0}
.chip{display:inline-block;background:var(--chip);border:1px solid var(--line);border-radius:3px;padding:1px 8px;margin:0 6px 4px 0;
color:var(--ink);text-decoration:none;font:11.5px/1.6 var(--mono)}
.chip:hover{border-color:var(--accent);color:var(--accent)}
.oc{display:inline-block;font:600 11px/1.6 var(--mono);padding:0 7px;border-radius:3px;border:1px solid var(--line);text-decoration:none;color:var(--ink)}
.oc-cited{color:var(--accent);border-color:var(--accent)}.oc-nothing{color:var(--muted)}
.oc-uncited,.oc-unchecked{color:var(--warn);border-color:var(--warn)}.oc-error{color:var(--bad,#e5484d);border-color:var(--bad,#e5484d)}
table.pbtable th[scope=row]{position:static;text-transform:none;font-size:12px;letter-spacing:0}table.pbtable td{white-space:nowrap}
table.pbleads td{white-space:normal;min-width:6em;font-size:12.5px}table.pbleads td.pbscore{min-width:0;
font:600 13px var(--mono);text-align:right}
.pblegend .oc{margin-right:2px}.pbans{border-top:1px solid var(--line);padding:6px 0 2px}.pbans h3{margin:6px 0;font-size:14px}
.pbtext{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:8px 12px;font-size:13px}
.hist{display:flex;align-items:flex-end;gap:2px;height:70px;background:var(--panel);border:1px solid var(--line);border-radius:6px;
padding:4px}.hist .bar{flex:1;height:100%;display:flex;align-items:flex-end}.hist .bar span{display:block;width:100%;
background:var(--accent);border-radius:2px 2px 0 0;opacity:.85}.hist .bar:hover span{opacity:1;box-shadow:0 0 8px var(--accent)}
.results{display:flex;gap:16px;align-items:flex-start;margin-top:8px}.results aside{flex:0 0 240px;font-size:12.5px}
.results aside h3{font:700 10px/1.4 var(--mono);text-transform:uppercase;letter-spacing:.12em;color:var(--muted);margin:12px 0 4px}
.results aside ul{list-style:none;margin:0;padding:0}.results aside li{display:flex;gap:6px;justify-content:space-between}
.results aside li span{font-family:var(--mono);font-size:11.5px;color:var(--muted)}
.results aside a{color:var(--accent);text-decoration:none}.results section{flex:1;min-width:0}
details.pivots{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:8px 14px;margin:6px 0 12px}
details.pivots summary{cursor:pointer;font:700 11px/1.6 var(--mono);text-transform:uppercase;letter-spacing:.1em;color:var(--accent)}
details.pivots h2{margin-top:12px}
.recdlg{width:min(860px,calc(100vw - 32px));max-height:calc(100vh - 48px);padding:0;border:1px solid var(--line);border-radius:8px;
background:var(--panel);color:var(--ink);box-shadow:var(--shadow)}
.recdlg[open]{display:flex;flex-direction:column}.recdlg::backdrop{background:rgba(0,0,0,.55)}
.recbar{display:flex;gap:8px;align-items:center;padding:10px 12px;border-bottom:1px solid var(--line)}
.rechead{flex:1;font-weight:600;font-family:var(--mono);overflow-wrap:anywhere}
.recbar button,.recbar a{font:inherit;font-size:13px;border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:4px;
padding:4px 10px;cursor:pointer;text-decoration:none}
.recjson{margin:0;padding:12px;overflow:auto;font:12px/1.5 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere}
textarea{font:12.5px/1.5 var(--mono);padding:8px 10px;border:1px solid var(--line);border-radius:4px;background:var(--panel);
color:var(--ink);width:min(760px,100%);min-height:180px;box-sizing:border-box}
textarea:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.kwform{flex-direction:column;align-items:stretch;max-width:760px}.kwform .row{display:flex;flex-wrap:wrap;gap:8px;align-items:end}
label.check{flex-direction:row;align-items:center;gap:6px;text-transform:none;letter-spacing:0;font:13px var(--sans);color:var(--ink)}
button.plain{background:var(--panel);color:var(--ink);border-color:var(--line);font-weight:400}
table.fs td.name{min-width:14em;overflow-wrap:break-word}table.fs td.nw a{color:var(--ink);text-decoration:none}
table.fs td.nw a:hover{color:var(--accent);text-decoration:underline}table.fs td a.reclink{text-decoration:none}
button.fstoggle{background:none;border:0;color:var(--accent);padding:0 6px 0 0;font:13px/1 var(--mono);width:1.3em;cursor:pointer;
font-weight:700}span.fsnone{display:inline-block;width:1.3em}
table.resizable th{cursor:pointer}table.resizable th:hover{color:var(--accent)}.sortmark{color:var(--accent)}
.colgrip{position:absolute;top:0;right:0;width:7px;height:100%;cursor:col-resize;touch-action:none;user-select:none}
.colgrip:hover,.colgrip:active{background:var(--accent-soft);border-right:2px solid var(--accent)}
table.resizable td{max-width:none;overflow:hidden}
table.resizable[data-sort=server] th{cursor:default}table.resizable[data-sort=server] th a{color:inherit}
table.resizable[data-sort=server]:not([style*=fixed]) td{max-width:520px}
"""


def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S") + (f".{t.microsecond:06d}".rstrip("0") if t.microsecond else "") + "Z"


def _cell(column: str, value: Any, host: str) -> str:
    if value is None:
        return '<td class="muted">—</td>'
    if isinstance(value, datetime):
        link = "time?" + urlencode({"host": host, "t": _iso(value), "w": 1})
        return f'<td class="nw"><a href="{_e(link)}" title="Alerts and EVTX events within a minute">{_e(_iso(value))}</a></td>'
    if column in ("details", "hard_links"):
        text = value if isinstance(value, str) else json.dumps(value)
        try:
            text = json.dumps(json.loads(text), indent=1)
        except (TypeError, ValueError):
            pass
        if len(text) > 20000:
            text = text[:20000] + "\n…"
        return f"<td><details><summary>show</summary><pre>{_e(text)}</pre></details></td>"
    if column == "full_path":
        link = "file?" + urlencode({"host": host, "path": value})
        return f'<td><a href="{_e(link)}" title="$MFT and USN for this path">{_e(value)}</a></td>'
    return f"<td>{_e(value)}</td>"


def _table(columns: list[str], rows: list[tuple], host: str) -> str:
    head = "".join(f"<th>{_e(c)}</th>" for c in columns)
    body = "".join("<tr>" + "".join(_cell(c, v, host) for c, v in zip(columns, r)) + "</tr>" for r in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'



# ---- Case files' two areas (/jsonl) ----
RECORDS_WHAT = ("What theramin's parsers wrote from the evidence: one record per line in .jsonl files (each parser's "
                "folder, and Normalized/, the copies loaded into DuckDB), plus their CSV and text output, the timeline "
                "and the summary. Search them as text, open one page by page.")
EVIDENCE_WHAT = ("Copies of the files on the disk image, made when it was processed: registry hives with their logs, "
                 "event logs, Prefetch, $MFT, scheduled tasks, browser and user files. They are kept in zips in each "
                 "host's Artifact folder with a SHA-256 manifest. Find a file by name to look at it or download it for "
                 "another tool.")
# What each evidence zip holds, by its kind (artifact_copy.zip_kind: files_<HOST>.zip ..., or the old Files.zip ...)
EVIDENCE_ZIPS = {
    "files": "Files from the volume as they were read: event logs, Prefetch, $MFT, tasks, WMI, SRUM, browser and "
                 "user files (hives too, for hosts processed before 2026-11-22)",
    "registry": "The registry hives as on the disk with their .LOG files (Original/), and after the logs were "
                    "replayed (Replayed/): what the registry parsers read",
    "credentials": "NTDS.dit, DPAPI keys, saved credentials, browser logins, SSH keys (SAM and SECURITY too, for "
                   "hosts processed before 2026-11-22)",
    "registry_credentials": "SAM and SECURITY as on the disk with their logs, and replayed",
}
EVIDENCE_FIND_LIMIT = 500
SECRET_LISTED = ("Credential files (SAM and SECURITY hives, NTDS.dit, secretsdump output, the credentials zips) are "
                 "listed but not served: start the server with --secret-files for them.")


def is_evidence(rel: str) -> bool:
    """A path (relative to a case folder) in the evidence area: a host's Artifact folder (or the case's own, when the
    folder served is a host), where th_artifact_copy.py keeps its zips and manifests."""
    parts = [x for x in (rel or "").split("/") if x]
    return any(x.lower() == "artifact" for x in parts[:2])


def evidence_dirs(root: Path) -> list[Path]:
    """The Artifact folders of root (a host folder) and of its host folders, links not followed."""
    out = []
    try:
        top = sorted((d for d in root.iterdir() if d.is_dir() and not d.is_symlink() and not d.name.startswith(".")),
                     key=lambda d: d.name.lower())
    except OSError:
        return out
    for d in top:
        if d.name.lower() == "artifact":
            out.append(d)
            continue
        try:
            out += sorted((a for a in d.iterdir() if a.name.lower() == "artifact" and a.is_dir() and not a.is_symlink()),
                          key=lambda a: a.name)
        except OSError:
            continue
    return out


NO_SHARED_LLM = "No shared LLM: set one in theramin's menu (option 5, then a), or choose Ollama on your computer on the Ask page"


class App:
    _key_seen: Optional[str] = None

    def __init__(self, paths: list[Path], asker: Any = None, ch: Any = None, profile: Any = None,
                 query_dirs: Optional[list] = None, llm_note: str = "",
                 state_dir: Optional[Path] = None, home: Optional[str] = None):
        self.paths, self.asker = paths, asker
        # --cases-root: what this server writes for the case (Ask log, LLM permission) goes to state_dir, not the
        # case folder (read-only to the service); home links back to the list of cases
        self.state_dir, self.home = state_dir, home
        self.ch = ch  # clickhouse_search.ClickHouse for /search, or None
        # The Ask panel's LLM: asker_profile is the llm_config.Profile it was built from (None: the --llm flags, or none)
        self.asker_profile, self.query_dirs, self.llm_note = profile, query_dirs or [], llm_note
        self.llm_lock = threading.Lock()
        # follows_config: the LLM came from llm.toml (not the --llm flags), so a change there (theramin's menu,
        # option 5 then a) reaches this case while the server runs; llm_name: --llm-profile's NAME, else the default
        self.follows_config, self.llm_name, self.config_stamp = False, None, None
        # Analysts who chose their own PC (llm_config.load_mine): who -> (url, model, Asker), built when first asked
        self.own_askers: dict[str, tuple] = {}
        self.case_set: Any = None   # --cases-root: the Cases this case belongs to (the shared LLM is every case's)
        self.refresh()

    # ---- the Ask panel's LLM: status, this case's permission, each analyst's own PC ----

    def case_folder(self) -> Path:
        """Where this case's LLM permission is kept (llm_consent.json): state_dir, else the first folder given, else
        the first file's."""
        if self.state_dir is not None:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            return self.state_dir
        return next((p for p in self.paths if p.is_dir()), self.paths[0].parent if self.paths else Path("."))

    # ---- the Case card (case_info.py): read with the browser's edits, edited from the summary's Overview ----

    def case_info_get(self) -> dict:
        """GET /case-info: every field (key, label, hint, value, editable), the summary's form of them, and the last
        browser edit's time and author. The values are case_info.json's with the browser's later edits."""
        from theramin_core.core import case_info as ci
        folder = next((p for p in self.paths if p.is_dir()), None)
        if folder is None:
            return {"fields": [], "summary": {}, "editable": False}
        state = self.case_folder()
        data = ci.merged(folder, state)
        edits = ci.read_edits(state)
        last = max(edits.values(), key=lambda e: str(e.get("at") or ""), default=None)
        return {"fields": [{"key": k, "label": label, "hint": hint, "value": str(data.get(k) or ""),
                            "editable": k in ci.EDITABLE} for k, label, hint in ci.FIELDS],
                "summary": ci.for_summary(folder, state), "editable": True,
                "edited": {"at": last.get("at"), "by": last.get("by")} if last else None}

    def case_info_post(self, body: dict, user: str = "") -> tuple[int, dict]:
        """POST /case-info {"values": {key: text}}: kept in the case's state folder (case_info.py's EDITS_FILE)."""
        from theramin_core.core import case_info as ci
        values = body.get("values")
        if not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values()):
            return 400, {"error": "values: an object of field: text"}
        try:
            ci.save_edits(self.case_folder(), values, by=user or None)
        except ValueError as exc:
            return 400, {"error": str(exc)}
        except OSError as exc:
            return 500, {"error": f"not saved: {type(exc).__name__}: {exc}"}
        return 200, self.case_info_get()

    def ask_log(self) -> Optional[Path]:
        """The Ask panel's tool-call log: in state_dir, else the Asker's default (the case folder)."""
        return self.case_folder() / _ask_log_name() if self.state_dir is not None else None

    @staticmethod
    def who(user: str, address: str) -> str:
        """Whose own-PC choice applies: the login name, else (no login) the browser's address."""
        return f"user:{user}" if user else f"addr:{address}" if address else ""

    def asker_for(self, user: str = "", address: str = "") -> tuple[Any, Any, Optional[dict]]:
        """(asker, profile, own): the analyst's own PC when they chose it (own: {"model", "port", "url"}), else the
        case's shared LLM (own None). The own Asker is built again when their address, port or model changed."""
        from theramin_core.core import case_ask, llm_config
        self.follow_config()
        key = self.who(user, address)
        choice = llm_config.load_mine(key) if key and address else None
        if choice is None:
            return self.asker, self.asker_profile, None
        prof = llm_config.own_profile(choice, address)
        with self.llm_lock:
            got = self.own_askers.get(key)
            if got is None or got[0] != prof.url or got[1] != prof.model:
                asker = case_ask.Asker(self.paths, prof.build(), max_steps=prof.steps, query_dirs=self.query_dirs,
                                       log=self.ask_log())
                got = self.own_askers[key] = (prof.url, prof.model, asker)
        return got[2], prof, {**choice, "url": prof.url}

    def ask_status(self, user: str = "", address: str = "") -> dict:
        from theramin_core.core import llm_config
        asker, prof, own = self.asker_for(user, address)
        # the analyst's choice (the page's "Who answers your questions"): only with the browser's address
        mine = {"mine": {"own": own, "address": address, "port": llm_config.OWN_PORT,
                         "shared": self.shared_view()}} if address else {}
        if not asker:
            return {"enabled": False, "error": self.llm_note or None, **mine}
        s = {**asker.status(), "private": bool(getattr(asker.provider, "private", False)), **mine}
        if prof is not None:
            s.update(profile=prof.name, endpoint=prof.endpoint, needs_consent=prof.needs_consent,
                     consent=llm_config.case_consent(self.case_folder(), prof))
        return s

    def ask(self, body: dict, user: str = "", address: str = "") -> dict:
        """user: the case server's login name (behind Caddy), kept with the question in the Ask log; "" for none.
        address: the browser's, for an analyst who chose their own PC."""
        from theramin_core.core import case_ask, llm_config
        asker, prof, _ = self.asker_for(user, address)
        if not asker:
            raise case_ask.AskError("No shared LLM: set one in theramin's menu (option 5, then a), or choose Ollama on your own PC above")
        if prof is not None and prof.needs_consent and not llm_config.case_consent(self.case_folder(), prof):
            raise case_ask.AskError(f"This case hasn't allowed {prof.endpoint}: allow it on the Ask page first")
        return asker.ask(str(body.get("question") or ""), body.get("conversation") or None, body.get("host") or None,
                         user=user or None)

    def mine_post(self, path: str, body: dict, user: str, address: str) -> tuple[int, dict]:
        """POST /llm/mine {model, port} (or {"shared": true}) and /llm/mine/models {port}: the analyst's own PC.
        Allowed with --no-llm-settings too: it changes no one else's LLM."""
        from theramin_core.core import llm_config
        key = self.who(user, address)
        if not key or not address:
            return 400, {"error": "The browser's address isn't known here"}
        try:
            if path == "/llm/mine/models":
                port = int(body.get("port") or llm_config.OWN_PORT)
                return 200, {"models": llm_config.list_models("openai", llm_config.own_url(address, port))}
            llm_config.save_mine(key, None if body.get("shared") else body.get("model"), body.get("port"))
            with self.llm_lock:
                self.own_askers.pop(key, None)
            return 200, self.ask_status(user, address)
        except ValueError as exc:   # LLMConfigError, a bad port
            return 400, {"error": str(exc)}
        except Exception as exc:  # noqa: BLE001 -- the PC didn't answer: said on the page
            return 502, {"error": f"{llm_config.own_url(address, int(body.get('port') or llm_config.OWN_PORT))}: {exc}"}

    def shared_view(self) -> Optional[dict]:
        """The shared LLM for the page, in words: {"model", "server", "address"} (never a key), or None."""
        from theramin_core.core import llm_config
        p = self.asker_profile
        if p is None and self.asker is None:
            return None
        if p is None:   # the --llm flags
            return {"model": self.asker.provider.label, "server": "", "address": ""}
        server = llm_config.PRESETS.get(p.kind or "", {}).get("label") or \
            ("Claude (Anthropic API)" if p.provider == "anthropic" else "OpenAI-compatible API")
        return {"model": p.model, "server": server, "address": "" if p.provider == "anthropic" else (p.url or "")}

    @staticmethod
    def _config_stamp() -> tuple:
        from theramin_core.core import llm_config
        out = []
        for f in (llm_config.default_path(), llm_config.keys_path()):
            try:
                st = f.stat()
                out.append((st.st_mtime_ns, st.st_size))
            except OSError:
                out.append(None)
        return tuple(out)

    def follow_config(self) -> None:
        """The shared LLM as llm.toml says now (theramin's menu, option 5 then a, changes it while the server runs):
        this case switches to it, or to none, at its next request -- not while a question is being answered."""
        if not self.follows_config:
            return
        stamp = self._config_stamp()
        if stamp == self.config_stamp:
            return
        from theramin_core.core import case_ask, llm_config
        with self.llm_lock:
            if self.asker and any(c.busy for c in self.asker.conversations.values()):
                return   # again at a later request
            self.config_stamp = stamp
        llm_config.apply_keys()
        cfg = llm_config.load()
        name = self.llm_name or cfg.default
        if not name:
            with self.llm_lock:
                self.asker, self.asker_profile, self.llm_note = None, None, NO_SHARED_LLM
            return
        try:
            profile = cfg.get(name)
            if profile == self.asker_profile and self.asker is not None and \
                    (profile.key_env() is None or self._key_seen == os.environ.get(profile.key_env() or "")):
                return
            self._switch(profile)
        except (llm_config.LLMConfigError, case_ask.AskError) as exc:
            with self.llm_lock:
                self.asker, self.asker_profile, self.llm_note = None, None, f"The shared LLM didn't start: {exc}"

    def _switch(self, profile) -> None:
        from theramin_core.core import case_ask
        provider = profile.build()   # one provider per case: Asker gives it that case's tools
        with self.llm_lock:
            self.asker = case_ask.Asker(self.paths, provider, max_steps=profile.steps, query_dirs=self.query_dirs,
                                        log=self.ask_log())
            self.asker_profile, self.llm_note = profile, ""
            self._key_seen = os.environ.get(profile.key_env() or "")

    def llm_post(self, path: str, body: dict, user: str = "") -> tuple[int, dict]:
        """POST /ask/consent {allow}: this case's permission for a shared LLM that sends case data off this machine;
        (status, JSON). user: who gave or withdrew it (the login name behind Caddy), else th_case_query.py. The shared
        LLM itself is set in theramin's menu (option 5, then a), not from the page."""
        from theramin_core.core import llm_config
        if path != "/ask/consent":
            return 404, {"error": "Not found"}
        self.follow_config()
        if self.asker_profile is None:
            return 409, {"error": "This LLM wasn't chosen from a profile: nothing to allow"}
        return 200, llm_config.set_case_consent(self.case_folder(), self.asker_profile, bool(body.get("allow")),
                                                by=user or "th_case_query.py")

    def refresh(self) -> None:
        self.dbs = find_databases(self.paths)
        self.summaries = find_summaries(self.paths)
        self.hosts, self.problems = host_databases(self.dbs) if duckdb else ({}, [])

    def server_links(self) -> list[str]:
        """The pages this case's summary and pages link to: the record search, whose page has the pivot forms (or,
        without ClickHouse, the query page), and the JSONL files."""
        return ((["search", "keywords"] if self.ch else ["query"] if duckdb is not None else [])
                + (["queries"] if duckdb is not None else []) + (["playbook"] if self.playbook_files() or self.leads_file() else [])
                + (["fs"] if duckdb is not None else []) + ["evidence", "jsonl"])

    # ---- the Ask AI playbook's results (case_playbook.py: `theramin playbook`), read as it writes them ----
    def playbook_dir(self) -> Optional[Path]:
        """Where `theramin playbook` keeps this case's results: the case's state folder (the service's, as given),
        else the one the command uses for a case folder of this name (resources.cases_state())."""
        if self.state_dir is not None:
            return self.state_dir
        folder = next((p for p in self.paths if p.is_dir()), None)
        if folder is None:
            return None
        from theramin_core.core import resources
        return resources.cases_state() / folder.resolve().name

    def playbook_files(self) -> list[Path]:
        d = self.playbook_dir()
        try:
            # your own playbooks' (--playbook FILE); the stock triage questions' results, from before leads replaced
            # them, aren't shown
            return (sorted(f for f in d.glob("playbook-*.json") if f.name != "playbook-triage.json")
                    if d is not None and d.is_dir() else [])
        except OSError:
            return []

    def leads_file(self) -> Optional[Path]:
        """`theramin playbook --leads`'s results (leads.json beside the playbooks'), or None."""
        d = self.playbook_dir()
        try:
            return d / "leads.json" if d is not None and (d / "leads.json").is_file() else None
        except OSError:
            return None

    # ---- a playbook run started from the Ask page: in this server, with its Ask AI model, one at a time ----
    PLAYBOOK_BUSY_SECONDS = 180   # results written this recently, by no run of this server: the command line's

    def _pb_state(self) -> dict:
        st = self.__dict__.setdefault("_pb", {"thread": None, "stop": None, "error": None, "ended": None})
        return st

    def playbook_status(self) -> dict:
        """The leads run's: {running (this server's run), elsewhere (leads.json being written by another run), done
        (leads explained), total (leads at the run's minimum score or more), updated, model, last: {host, start,
        score, outcome}, error, page, by (who started this server's last run, behind Caddy)}."""
        from theramin_core.core import case_playbook
        st = self._pb_state()
        running = bool(st["thread"] and st["thread"].is_alive())
        path = self.leads_file()
        data = case_playbook.read_results(path) if path else {}
        leads = list((data.get("leads") or {}).values())
        todo = [e for e in leads if (e.get("score") or 0) >= data.get("min_score", 1)]
        done = [e for e in todo if "outcome" in e]
        updated = parse_time(data.get("updated") or "")
        recent = bool(updated and (datetime.now(timezone.utc).replace(tzinfo=None) - updated).total_seconds()
                      < self.PLAYBOOK_BUSY_SECONDS)
        last = max(done, key=lambda e: e.get("at", ""), default=None)
        # written lately by no run of this server: another run's (theramin playbook on the command line); this
        # server's own run that just ended or stopped is not
        ours = bool(st["ended"] and updated and updated <= st["ended"])
        return {"running": running, "elsewhere": (not running) and recent and len(done) < len(todo) and not ours,
                "done": len(done), "total": len(todo), "updated": data.get("updated"), "model": data.get("model"),
                "last": {k: last.get(k) for k in ("host", "start", "score", "outcome")} if last else None,
                "error": st["error"], "stopping": bool(running and st["stop"] and st["stop"].is_set()),
                "page": "playbook" if path or self.playbook_files() else None, "by": st.get("by")}

    def _lead_asker(self, out_dir: Path, provider: Any = None):
        """A leads run's Asker (its own, with the leads' tools; tests replace it): provider is the model of whoever
        started it (playbook_post), else the shared one."""
        from theramin_core.core import case_playbook
        return case_playbook.lead_asker(self.paths, provider or self.asker.provider, log=out_dir / "playbook-ask.log",
                                        query_dirs=self.query_dirs)

    def playbook_post(self, path: str, body: dict, user: str = "", address: str = "") -> tuple[int, dict]:
        """POST /playbook/run {"again": bool, "min_score": int}: the leads of every host, in the background (one run at
        a time; refused while the command line runs one on this case), with the model that answers the analyst who
        started it on the Ask page: Ollama on their computer if they chose it (it must stay on until the run ends),
        else the shared one; /playbook/stop: it ends after the lead being explained. user: who started it (the login
        name behind Caddy), in the status; address: their browser's."""
        from theramin_core.core import case_ask, case_playbook, llm_config
        st = self._pb_state()
        running = bool(st["thread"] and st["thread"].is_alive())
        if path == "/playbook/stop":
            if running:
                st["stop"].set()
            return 200, self.playbook_status()
        if running:
            return 409, {"error": "A leads run is going: wait for it, or stop it"}
        if self.playbook_status()["elsewhere"]:
            return 409, {"error": "A leads run is writing this case's results (theramin playbook on the command line): "
                                  "wait for it"}
        chosen, prof, own = self.asker_for(user, address)
        if not chosen:
            return 503, {"error": "No model: choose Ollama on your computer under Who answers your questions, or set "
                                  "the case server's model in theramin's menu (option 5, then a)"}
        if prof is not None and prof.needs_consent and not llm_config.case_consent(self.case_folder(), prof):
            return 409, {"error": f"This case hasn't allowed {prof.endpoint}: allow it above first"}
        out_dir = self.playbook_dir()
        if out_dir is None:
            return 500, {"error": "No folder for this case's results"}
        try:
            min_score = int(body.get("min_score", case_playbook.MIN_SCORE))
        except (TypeError, ValueError):
            return 400, {"error": "min_score: a whole number"}
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return 500, {"error": str(exc)}
        asker = self._lead_asker(out_dir, chosen.provider)
        asker.case.sync()
        hosts = sorted(asker.case.hosts)
        if not hosts:
            return 409, {"error": "The case has no processed host"}
        case = next((p for p in self.paths if p.is_dir()), self.paths[0])
        stop = threading.Event()

        def work():
            try:
                case_playbook.run_leads(asker, case, hosts, out_dir / "leads.json", again=bool(body.get("again")),
                                        model=asker.provider.label, min_score=min_score, out=sys.stderr, stop=stop)
            except Exception as exc:  # noqa: BLE001 -- shown on the page
                st["error"] = f"{type(exc).__name__}: {exc}"
            finally:
                st["ended"] = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0) + timedelta(seconds=1)
        st.update(stop=stop, error=None, by=user or None, thread=threading.Thread(target=work, name="playbook", daemon=True))
        st["thread"].start()
        return 200, self.playbook_status()

    PLAYBOOK_OUTCOMES = {"cited": "found, with records that are in the case",
                         "uncited": "found, no record cited: check it",
                         "unchecked": "cites an ID that isn't a record",
                         "nothing": "found nothing", "error": "no answer"}

    def playbook(self, q: dict) -> tuple[int, str]:
        """/playbook: the table (hosts by questions, each cell its outcome) and the answers, each with its cited records
        (opened as the record search's are), the tools it used and its time; ?host=, ?question=, ?check=1 (only
        uncited, unchecked and error) narrow the answers. A run still going: the page reloads each minute."""
        from theramin_core.core import case_ask, case_playbook
        files = self.playbook_files()
        leads = self.leads_file()
        if not files and not leads:
            return 404, self.page("Playbook", "<h1>Playbook</h1><p class='muted'>No playbook has run on this case. On the "
                                  "processing machine: <code>sudo theramin playbook &lt;case&gt;</code> (or menu l), or "
                                  "the Playbook panel on the summary's Ask AI page.</p>")
        names = [f.name[len("playbook-"):-len(".json")] for f in files] + (["leads"] if leads else [])
        lead_data = case_playbook.read_results(leads) if leads else {}
        if lead_data.get("incidents"):
            names.append("incidents")
        name = q.get("name") if q.get("name") in names else ("leads" if leads else names[0])
        if name == "leads":
            return self._leads_page(q, names, lead_data)
        if name == "incidents":
            return self._incidents_page(names, lead_data)
        data = case_playbook.read_results(files[names.index(name)])
        answers = data.get("answers") or {}
        # your own playbook's questions as its results name them (its file is wherever you keep it)
        order = data.get("questions") or list(dict.fromkeys(e.get("question", "") for e in answers.values()))
        questions = [(i, i) for i in order]
        hosts = sorted({e.get("host", "") for e in answers.values()})
        done, total = len(answers), len(hosts) * len(questions)
        updated = parse_time(data.get("updated") or "")
        running = bool(updated and done < total and (datetime.now(timezone.utc).replace(tzinfo=None) - updated).total_seconds() < 900)

        def cell_href(h, qid):
            return "playbook?" + urlencode({"name": name, "host": h, "question": qid}) + f"#a-{h}-{qid}"

        head = "".join(f"<th title='{_e(t)}'>{_e(t)}</th>" for _, t in questions)
        rows = ""
        for h in hosts:
            cells = ""
            for qid, _ in questions:
                e = answers.get(f"{h}|{qid}")
                oc = e.get("outcome", "") if e else ""
                cells += (f"<td><a class='oc oc-{_e(oc)}' href='{_e(cell_href(h, qid))}' title='{_e(self.PLAYBOOK_OUTCOMES.get(oc, ''))}"
                          f"{' · ' + str(e.get('seconds')) + ' s' if e else ''}'>{_e(oc)}</a></td>" if e
                          else "<td class='muted'>—</td>")
            rows += f"<tr><th scope='row'><a href='{_e('playbook?' + urlencode({'name': name, 'host': h}))}'>{_e(h)}</a></th>{cells}</tr>"
        legend = " · ".join(f"<span class='oc oc-{k}'>{k}</span> {_e(v)}" for k, v in self.PLAYBOOK_OUTCOMES.items())

        want_h, want_q, check = q.get("host", ""), q.get("question", ""), bool(q.get("check"))
        shown = [e for e in sorted(answers.values(), key=lambda e: (e.get("host", ""), [i for i, _ in questions].index(e["question"])
                                                                   if e.get("question") in [i for i, _ in questions] else 99))
                 if (not want_h or e.get("host") == want_h) and (not want_q or e.get("question") == want_q)
                 and (not check or e.get("outcome") in ("uncited", "unchecked", "error"))]
        titles = dict(questions)
        answer_html = self._pb_answer_html

        blocks = []
        for e in shown:
            qid, h = e.get("question", ""), e.get("host", "")
            tools = ", ".join(dict.fromkeys(e.get("tools") or [])) or "none"
            cited = e.get("citations") or {}
            real = sum(1 for v in cited.values() if v)
            blocks.append(
                f"<section class='pbans' id='a-{_e(h)}-{_e(qid)}'><h3><span class='oc oc-{_e(e.get('outcome', ''))}'>{_e(e.get('outcome', ''))}</span> "
                f"{_e(h)} · {_e(titles.get(qid, qid))}</h3>"
                f"<p class='muted'>{_e(e.get('asked', ''))}</p>"
                + (f"<p class='warn'>{_e(e['error'])}</p>" if e.get("error") else f"<div class='pbtext'>{answer_html(e)}</div>")
                + f"<p class='muted'>{real} of {len(cited)} cited record(s) in the case · tools: {_e(tools)} · "
                f"{_e(str(e.get('seconds', '?')))} s · {_e(e.get('at', ''))}</p></section>")
        filt = [x for x in ((f"host {want_h}" if want_h else ""), (f"question {titles.get(want_q, want_q)}" if want_q else ""),
                            ("only the ones to check" if check else "")) if x]
        tabs = "".join(f"<a class='{'on' if n == name else ''}' href='{_e('playbook?' + urlencode({'name': n}))}'>{_e(PLAYBOOK_TAB.get(n, n))}</a>"
                       for n in names) if len(names) > 1 else ""
        status = (f"<p class='warn'>Running: {done} of {total} answered, the last at {_e(data.get('updated', ''))}. "
                  "This page reloads every minute.</p>" if running else
                  f"<p class='muted'>{done} of {total} answered" + (" (a run stopped part way: run it again to go on)" if done < total else "")
                  + ".</p>")
        body = (f"<h1>Playbook · {_e(name)}</h1>" + (f"<div class='cftabs'>{tabs}</div>" if tabs else "")
                + f"<p class='muted'>{_e(data.get('model', '?'))} · started {_e(data.get('started', '?'))} · "
                f"last answer {_e(data.get('updated', '?'))}. Each answer is a lead: open its records before you rely on it, "
                "and flag them in the case summary.</p>" + status
                + f"<div class='scroll'><table class='pbtable'><thead><tr><th>Host</th>{head}</tr></thead><tbody>{rows}</tbody></table></div>"
                + f"<p class='muted pblegend'>{legend}</p>"
                + "<h2>Answers" + (f" · {_e(', '.join(filt))}" if filt else "") + "</h2><p>"
                + (f"<a class='chip' href='{_e('playbook?' + urlencode({'name': name}))}'>every answer</a>" if filt else "")
                + f"<a class='chip' href='{_e('playbook?' + urlencode({'name': name, 'check': '1'}))}'>only the ones to check</a></p>"
                + ("".join(blocks) or "<p class='muted'>None.</p>"))
        page = self.page(f"Playbook {name}", body)
        if running:
            page = page.replace("<head>", "<head><meta http-equiv='refresh' content='60'>", 1)
        return 200, page

    @staticmethod
    def _pb_answer_html(e: dict) -> str:
        """A playbook answer or a lead's account: its cited records as links that open the record (an ID that isn't a
        record marked), **bold** and `code` as such."""
        cited = e.get("citations") or {}
        text = _e(e.get("answer") or "")

        def link(m):
            i = m.group(1)
            if cited.get(i):
                c = cited[i]
                tip = " · ".join(str(x) for x in (c.get("artifact_type"), c.get("timestamp_utc"), c.get("computer_name")) if x)
                return (f"<a class='reclink' href='record?{urlencode({'doc_id': i})}' data-title='{_e(tip or i)}' "
                        f"title='{_e(tip)}'>{i}</a>")
            return f"<span class='warn' title='not a record in this case'>{i}</span>"
        text = re.sub(r"\b([0-9a-f]{40})\b", link, text)
        # the model writes Markdown: **bold** and `code` shown as such; tables and lists read well as written
        text = re.sub(r"\*\*([^*\n]{1,200})\*\*", r"<b>\1</b>", text)
        return re.sub(r"`([^`\n]{1,200})`", r"<code>\1</code>", text)

    def _leads_page(self, q: dict, names: list[str], data: dict) -> tuple[int, str]:
        """/playbook?name=leads: every lead (`theramin playbook --leads`), highest score first, with why it scored
        so, its alerts and the model's account; ?host=, ?min= (a score), ?check=1 (uncited, unchecked, error) narrow
        the leads shown below the table. A run still going: the page reloads each minute."""
        leads = sorted((data.get("leads") or {}).values(),
                       key=lambda e: (-(e.get("score") or 0), e.get("host", ""), e.get("start", "")))
        min_score = data.get("min_score", 1)
        todo = [e for e in leads if (e.get("score") or 0) >= min_score]
        done = sum(1 for e in todo if "outcome" in e)
        updated = parse_time(data.get("updated") or "")
        running = bool(updated and done < len(todo)
                       and (datetime.now(timezone.utc).replace(tzinfo=None) - updated).total_seconds() < 900)

        def anchor(e):
            return "l-" + re.sub(r"[^A-Za-z0-9_-]", "-", f"{e.get('host', '')}-{e.get('start', '')}")

        def when(e):
            return (e.get("start") or "")[:16].replace("T", " ")

        def href(**kw):
            return "playbook?" + urlencode({"name": "leads", **{k: v for k, v in kw.items() if v}})

        rows = ""
        for e in leads:
            oc = e.get("outcome", "")
            ans = (f"<a class='oc oc-{_e(oc)}' href='{_e(href(host=e.get('host')) + '#' + anchor(e))}' "
                   f"title='{_e(self.PLAYBOOK_OUTCOMES.get(oc, ''))}'>{_e(oc)}</a>" if oc else "<span class='muted'>not asked</span>")
            rows += (f"<tr><td class='pbscore'{self._sort_value(e.get('score') or 0)}>{_e(str(e.get('score', '')))}</td>"
                     f"<th scope='row'><a href='{_e(href(host=e.get('host')))}'>{_e(e.get('host', ''))}</a></th>"
                     f"<td>{_e(when(e))}</td><td>{_e('; '.join(e.get('rules') or {}))}</td>"
                     f"<td>{_e('; '.join(e.get('reasons') or []))}</td><td>{ans}</td></tr>")

        want_h, check = q.get("host", ""), bool(q.get("check"))
        try:
            want_min = int(q.get("min", ""))
        except ValueError:
            want_min = None
        shown = [e for e in leads if (not want_h or e.get("host") == want_h)
                 and (want_min is None or (e.get("score") or 0) >= want_min)
                 and (not check or e.get("outcome") in ("uncited", "unchecked", "error"))]
        blocks = []
        for e in shown:
            cited = e.get("citations") or {}
            real = sum(1 for v in cited.values() if v)
            rules = "; ".join(f"{r} ×{n}" for r, n in (e.get("rules") or {}).items())
            win = e.get("window") or []
            if "outcome" not in e:
                account = "<p class='muted'>Not asked: its score is below the run's minimum (--min-score).</p>"
            elif e.get("error"):
                account = f"<p class='warn'>{_e(e['error'])}</p>"
            else:
                account = f"<div class='pbtext'>{self._pb_answer_html(e)}</div>"
            blocks.append(
                f"<section class='pbans' id='{anchor(e)}'><h3><span class='oc'>score {_e(str(e.get('score', '')))}</span> "
                + (f"<span class='oc oc-{_e(e['outcome'])}'>{_e(e['outcome'])}</span> " if e.get("outcome") else "")
                + f"{_e(e.get('host', ''))} · {_e(when(e))}</h3>"
                f"<p class='muted'>Alerts: {_e(rules)}</p>"
                f"<p class='muted'>Why this score: {_e('; '.join(e.get('reasons') or []) or '-')}</p>"
                + (f"<p class='muted'>Window read: {_e(win[0])} to {_e(win[1])} (UTC)</p>" if len(win) == 2 else "")
                + account
                + (f"<p class='muted'>{real} of {len(cited)} cited record(s) in the case · tools: "
                   f"{_e(', '.join(dict.fromkeys(e.get('tools') or [])) or 'none')} · {_e(str(e.get('seconds', '?')))} s · "
                   f"{_e(e.get('at', ''))}</p>" if "outcome" in e else "")
                + "</section>")
        filt = [x for x in ((f"host {want_h}" if want_h else ""), (f"score {want_min} or more" if want_min is not None else ""),
                            ("only the ones to check" if check else "")) if x]
        tabs = "".join(f"<a class='{'on' if n == 'leads' else ''}' href='{_e('playbook?' + urlencode({'name': n}))}'>{_e(PLAYBOOK_TAB.get(n, n))}</a>"
                       for n in names) if len(names) > 1 else ""
        status = (f"<p class='warn'>Running: {done} of {len(todo)} lead(s) explained, the last at "
                  f"{_e(data.get('updated', ''))}. This page reloads every minute.</p>" if running else
                  f"<p class='muted'>{len(leads)} lead(s); {done} of the {len(todo)} with a score of {_e(str(min_score))} "
                  "or more explained" + (" (a run stopped part way: run it again to go on)" if done < len(todo) else "")
                  + ".</p>")
        top = max([e.get("score") or 0 for e in leads] or [0])
        body = ("<h1>Playbook · leads</h1>" + (f"<div class='cftabs'>{tabs}</div>" if tabs else "")
                + f"<p class='muted'>{_e(data.get('model', '?'))} · started {_e(data.get('started', '?'))} · last answer "
                f"{_e(data.get('updated', '?'))}. A lead is a host's alerts close in time. Its score is worked out from "
                "its records (alert level, public addresses, programs written to user folders, services run from them "
                "or through a shell; less when every alert matches a known pattern), not by the model; the model "
                "explains each lead from its window, without a verdict. Open the cited records before you rely on an "
                "account, and flag them in the case summary.</p>" + status
                # sortable and resizable as the saved queries' results (RESIZE_JS), widths kept as "playbook-leads"
                + f"<div class='scroll'><table class='pbtable pbleads resizable' data-key='playbook-leads'><thead><tr>"
                f"<th>Score</th><th>Host</th><th>Time (UTC)</th><th>Alerts</th><th>Why</th><th>Answer</th></tr></thead>"
                f"<tbody>{rows}</tbody></table></div>{RESIZE_SCRIPT}"
                + "<h2>Leads" + (f" · {_e(', '.join(filt))}" if filt else "") + "</h2><p>"
                + (f"<a class='chip' href='{_e(href())}'>every lead</a>" if filt else "")
                + (f"<a class='chip' href='{_e(href(min=str(max(1, top - 2))))}'>score {max(1, top - 2)} or more</a>" if top > 1 else "")
                + f"<a class='chip' href='{_e(href(check='1'))}'>only the ones to check</a></p>"
                + ("".join(blocks) or "<p class='muted'>None.</p>"))
        page = self.page("Playbook leads", body)
        if running:
            page = page.replace("<head>", "<head><meta http-equiv='refresh' content='60'>", 1)
        return 200, page

    def _incidents_page(self, names: list[str], data: dict) -> tuple[int, str]:
        """/playbook?name=incidents: the leads run's incidents (leads on several hosts joined, case_report/incidents.py),
        highest score first, each with why it scored so, its leads and the model's account across the hosts."""
        incs = sorted((data.get("incidents") or {}).values(), key=lambda e: (-(e.get("score") or 0), e.get("start", "")))

        def anchor(e):
            return "i-" + re.sub(r"[^A-Za-z0-9_-]", "-", e.get("id", ""))

        def when(e):
            return (e.get("start") or "")[:16].replace("T", " ")

        rows, blocks = "", []
        for e in incs:
            oc = e.get("outcome", "")
            ans = (f"<a class='oc oc-{_e(oc)}' href='#{anchor(e)}' title='{_e(self.PLAYBOOK_OUTCOMES.get(oc, ''))}'>"
                   f"{_e(oc)}</a>" if oc else "<span class='muted'>not asked</span>")
            rows += (f"<tr><td class='pbscore'{self._sort_value(e.get('score') or 0)}>{_e(str(e.get('score', '')))}</td>"
                     f"<th scope='row'>{_e(', '.join(e.get('hosts') or []))}</th><td>{_e(when(e))}</td>"
                     f"<td>{_e('; '.join(e.get('reasons') or []))}</td><td>{ans}</td></tr>")
            leads = "".join(f"<li>{_e(l.get('host', ''))} · {_e((l.get('start') or '')[:16].replace('T', ' '))} · score "
                            f"{_e(str(l.get('score', '')))} · <span class='muted'>{_e('; '.join(l.get('rules') or []))}</span>"
                            f"</li>" for l in e.get("leads") or [])
            if "outcome" not in e:
                account = "<p class='muted'>Not asked: its score is below the run's minimum, or the run stopped first.</p>"
            elif e.get("error"):
                account = f"<p class='warn'>{_e(e['error'])}</p>"
            else:
                account = f"<div class='pbtext'>{self._pb_answer_html(e)}</div>"
            cited = e.get("citations") or {}
            blocks.append(
                f"<section class='pbans' id='{anchor(e)}'><h3><span class='oc'>score {_e(str(e.get('score', '')))}</span> "
                + (f"<span class='oc oc-{_e(oc)}'>{_e(oc)}</span> " if oc else "")
                + f"{_e(', '.join(e.get('hosts') or []))} · {_e(when(e))}</h3>"
                f"<p class='muted'>Why this score: {_e('; '.join(e.get('reasons') or []) or '-')}</p>"
                + (f"<p class='muted'>Reached from: {_e(', '.join(e['outside']))}</p>" if e.get("outside") else "")
                + f"<ul class='plain'>{leads}</ul>" + account
                + (f"<p class='muted'>{sum(1 for v in cited.values() if v)} of {len(cited)} cited record(s) in the case "
                   f"· {_e(str(e.get('seconds', '?')))} s · {_e(e.get('at', ''))}</p>" if oc else "")
                + "</section>")
        tabs = "".join(f"<a class='{'on' if n == 'incidents' else ''}' href='{_e('playbook?' + urlencode({'name': n}))}'>"
                       f"{_e(PLAYBOOK_TAB.get(n, n))}</a>" for n in names)
        body = ("<h1>Playbook · activity clusters</h1>" + f"<div class='cftabs'>{tabs}</div>"
                + f"<p class='muted'>{_e(data.get('model', '?'))} · last answer {_e(data.get('updated', '?'))}. An "
                "activity cluster is leads on different hosts joined by lateral movement between those hosts in the leads' "
                "windows, or by an account, address, service or program both leads name. Its score is worked out in "
                "code (the case summary's Activity clusters page says how), not by the model; the model explains it from its "
                "leads' accounts, without a verdict. Open the cited records before you rely on it.</p>"
                + f"<div class='scroll'><table class='pbtable resizable' data-key='playbook-incidents'><thead><tr>"
                "<th>Score</th><th>Hosts</th><th>Time (UTC)</th><th>Why</th><th>Answer</th></tr></thead>"
                f"<tbody>{rows}</tbody></table></div>{RESIZE_SCRIPT}<h2>Activity clusters</h2>"
                + ("".join(blocks) or "<p class='muted'>None.</p>"))
        return 200, self.page("Playbook activity clusters", body)

    def nav(self) -> str:
        """The header's links: the case's summary (or query page), the ways to search it (record search, keyword lists,
        saved queries, Ask AI), then after a bar the file pages (the summary keeps those in its menu's File system
        group; these pages have no menu), and last, after another bar, All cases (the list) when there is one."""
        names = {"search": "Record search", "keywords": "Keyword lists", "query": "Query", "queries": "Saved queries",
                 "playbook": "Playbook", "fs": "Browse filesystem", "evidence": "Evidence files", "jsonl": "Case files"}
        files = ("fs", "evidence", "jsonl")
        links = [f'<a href="./">{"Case summary" if self.summaries else "Case"}</a>']
        links += [f'<a href="{k}">{names[k]}</a>' for k in self.server_links() if k not in files]
        if self.summaries:
            links.append('<a href="./#ask">Ask AI</a>')
        file_links = [f'<a href="{k}">{names[k]}</a>' for k in self.server_links() if k in files]
        return ' <span class="muted">·</span> '.join(links) + \
            (' <span class="muted">|</span> ' + ' <span class="muted">·</span> '.join(file_links) if file_links else "") + \
            (f' <span class="muted">|</span> <a href="{_e(self.home)}">All cases</a>' if self.home else "")

    def page(self, title: str, body: str) -> str:
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,'
                f'initial-scale=1"><title>{_e(title)}</title>{brand.FAVICON_LINK}{brand.THEME_SCRIPT}<style>{_STYLE}</style>'
                f'</head><body><header><div class="topbar">{brand.brand(self.home or "./")}<nav>{self.nav()}'
                f' <span class="where">· {_e(", ".join(str(p) for p in self.paths))}</span></nav>{brand.TOGGLE}</div></header>'
                f'<main>{body}</main>{RECORD_SCRIPT}</body></html>')

    def pivot_forms(self) -> str:
        """The pivots' forms (the summary's clock and file buttons open the same pages): around a time, a file."""
        if not self.hosts:
            return ""
        return (f"<h2>Around a time</h2><form action='time'>{self._host_select('')}" + time_field("t", "Time (UTC)", "", True)
                + "<label>Minutes either side<input name='w' type='number' "
                f"min='0' max='1440' value='{DEFAULT_WINDOW}'></label><button>Alerts &amp; EVTX</button>"
                "<button formaction='records'>Every record</button></form>"
                f"<h2>A file</h2><form action='file'>{self._host_select('')}<label>Path<input name='path' size='60' "
                "placeholder='C:\\Users\\x\\a.exe' required></label><button>$MFT &amp; USN</button></form>")

    def _host_select(self, host: str) -> str:
        opts = "".join(f'<option{" selected" if h == host else ""}>{_e(h)}</option>' for h in self.hosts)
        return f'<label>Host<select name="host">{opts}</select></label>'

    def index(self) -> str:
        if duckdb is None:
            return self.page("Case query", f"<p class='warn'>duckdb is not installed in {_e(sys.executable)}.</p>")
        rows = "".join(f"<tr><td>{_e(h)}</td><td>{_e(db)}</td></tr>" for h, db in self.hosts.items())
        summaries = "".join(f"<li><a href='summary/{i}'>{_e(f)}</a></li>" for i, f in enumerate(self.summaries))
        problems = "".join(f"<p class='warn'>{_e(p)}</p>" for p in self.problems)
        return self.page("Case query", (
            "<h1>Query</h1><p class='muted'>The case summary's pivot buttons open these pages; or search here.</p>" + problems +
            (f"<h2>Search</h2><form action='search'><label>Text (every word; \"exact text\"; -exclude; a OR b; ( ))<input name='q' size='60' "
             "autofocus></label><button>Search</button></form>" if self.ch else "") +
            (f"<h2>Case summary</h2><ul>{summaries}</ul>" if summaries else "") +
            self.pivot_forms() +
            f"<h2>Hosts</h2><div class='scroll'><table><thead><tr><th>Host</th><th>DuckDB file</th></tr></thead><tbody>{rows}"
            "</tbody></table></div>"))

    def summary_source(self, n: str, base: str = "..") -> Optional[tuple[Path, str]]:
        """(the case_summary.html file, the mark that tells it it is served here: base is the case's own URL,
        relative to the page's), or None. The handler sends the file with the mark after its <head> (send_summary)."""
        if not (n.isdigit() and int(n) < len(self.summaries)):
            self.refresh()  # a summary built since this started
        if not n.isdigit() or int(n) >= len(self.summaries):
            return None
        # --cases-root: the list is one folder up from the case (/cases/<name>/ -> /)
        return self.summaries[int(n)], served_mark(base, self.server_links(), "../../" if self.home else "")

    def summary(self, n: str, base: str = "..") -> Optional[str]:
        """A case_summary.html, marked as served here, as text, or None (the handler streams it instead)."""
        src = self.summary_source(n, base)
        if src is None:
            return None
        return src[0].read_text(encoding="utf-8").replace("<head>", "<head>" + src[1], 1)

    def home_page(self) -> tuple[Any, str]:
        """The case's own page: ((file, mark), "summary") its first case summary, else (body, "page") the query page;
        a summary written before it could be served here (its script takes its base as the folder above it) is
        ("summary/0", "redirect") until the case is post-processed again."""
        src = self.summary_source("0", base=".")
        if src is None:
            return self.index(), "page"
        # sent in the current page (summary_layout), every laid-out summary reads its base as this server marks it
        return (src, "summary") if summary_layout(src[0]) or summary_servable(src[0]) else ("summary/0", "redirect")

    def roots(self) -> list[Path]:
        """The folders whose .jsonl files /jsonl lists: each folder given (a .duckdb file: its folder)."""
        out: list[Path] = []
        for p in self.paths:
            d = p if p.is_dir() else p.parent
            if d not in out:
                out.append(d)
        return out

    # Credential files (jsonl_browse.is_secret) open and download only with --secret-files
    secret_files = False

    def _root(self, q: dict) -> tuple[Optional[Path], int, str]:
        roots = self.roots()
        try:
            r = int(q.get("r") or 0)
        except ValueError:
            r = -1
        if not 0 <= r < len(roots):
            return None, r, ""
        return roots[r], r, (f"<input type='hidden' name='r' value='{r}'>" if len(roots) > 1 else "")

    def _secret_refused(self, path: Path) -> bool:
        return not self.secret_files and _jsonl().is_secret(path)

    def jsonl(self, q: dict) -> tuple[int, str]:
        """The Case files page: every file in the case folder by folder (dir=), found by name (name=), the .jsonl files
        as one list (kind=jsonl), one file opened (file=), a folder's text files searched (q=), a zip browsed (zip=,
        with in= a folder in it, member= a file in it, name= paths containing)."""
        jb = _jsonl()
        root, r, rsel = self._root(q)
        if root is None:
            return 404, self.page("Case files", "<p class='warn'>No such folder.</p>")
        if "zip" in q:
            return self._zip_page(jb, root, r, rsel, q)
        if q.get("view") == "evidence":
            return 200, self._evidence_page(jb, root, r, rsel, q.get("find", "").strip())
        text = q.get("q", "")
        if "file" not in q and "dir" not in q and text:  # dir= (the whole case): an empty value isn't in q
            q = {**q, "dir": ""}
        if "file" in q:
            path = jb.any_file(root, q["file"])
            if path is None:
                return 404, self.page("Case files", "<p class='warn'>Not a file in this case.</p>")
            if self._secret_refused(path):
                return 403, self.page("Case files", _SECRET_NOTE)
            k = jb.kind(path)
            if k == "text" or jb.is_jsonl(path):
                return 200, self._jsonl_scan(jb, root, r, rsel, [path], [q["file"]], ("file", q["file"]), text, q.get("at"))
            return 200, self._file_page(jb, root, r, q["file"], path, k)
        under = q.get("dir", "")
        if jb.safe_dir(root, under) is None:
            return 404, self.page("Case files", "<p class='warn'>Not a folder in this case.</p>")
        if text:
            # a search of the parsed records leaves the evidence folders (Artifact/: the zips' manifests) out
            listed = [f for f in jb.text_files(root, under) if not self._secret_refused(root / f["path"])
                      and (is_evidence(under) or not is_evidence(f["path"]))]
            files, rels = [root / f["path"] for f in listed], [f["path"] for f in listed]
            return 200, self._jsonl_scan(jb, root, r, rsel, files, rels, ("dir", under), text, q.get("at"))
        if q.get("kind") == "jsonl":
            return 200, self._jsonl_list(root, r, rsel, under, q.get("name", ""))
        if not under and not q.get("name") and q.get("view") != "records":
            return 200, self._files_home(jb, root, r, rsel)
        return 200, self._folder_page(jb, root, r, rsel, under, q.get("name", ""))

    # ---- the two areas of Case files: what the parsers wrote, and the files copied from the disk ----

    def _tabs(self, r: int, rsel: str, area: str) -> str:
        """Case files' tab bar (area: "home" or "records") and, inside an area, what it holds. The Evidence
        files pages ("evidence") are their own, with no tabs: what they hold only."""
        if area == "evidence":
            return f"<p class='cfwhat'>{EVIDENCE_WHAT}</p>"
        links = [("home", "Case files", "jsonl" + (f"?r={r}" if rsel else "")),
                 ("records", "Parsed records", "jsonl?" + self._q(r, rsel, view="records"))]
        bar = "<nav class='cftabs'>" + "".join(
            f"<a{' class=on' if k == area else ''} href='{_e(h)}'>{_e(t)}</a>" for k, t, h in links) + "</nav>"
        what = {"records": RECORDS_WHAT, "evidence": EVIDENCE_WHAT}.get(area)
        return bar + (f"<p class='cfwhat'>{what}</p>" if what else "")

    def _evidence_zips(self, jb: Any, root: Path) -> list[dict]:
        """Each host's evidence zips (th_artifact_copy.py's, in <HOST>/Artifact/, or Artifact/ when root is a host):
        [{host, rel, name, holds, size, files, unzipped, secret, manifest, readable}]."""
        out = []
        for art in evidence_dirs(root):
            host = art.parent.name if art.parent != root else root.name
            mans = {m.name.lower(): m for m in art.glob("*-manifest.jsonl")}
            for z in sorted(art.iterdir(), key=lambda x: x.name.lower()):
                if not z.is_file() or z.is_symlink() or not jb.is_zip(z):
                    continue
                man = mans.get((_artifact_copy().zip_manifest(z.name) or "").lower())
                row = {"host": host, "rel": z.relative_to(root).as_posix(), "name": z.name,
                       "holds": EVIDENCE_ZIPS.get(_artifact_copy().zip_kind(z.name) or "", ""), "size": z.stat().st_size, "files": 0, "unzipped": 0,
                       "secret": self._secret_refused(z), "readable": False,
                       "manifest": man.relative_to(root).as_posix() if man else None}
                zf = jb.open_zip(z)
                if zf is not None:
                    with zf:
                        infos = [i for i in zf.infolist() if not i.is_dir()]
                    row.update(files=len(infos), unzipped=sum(i.file_size for i in infos), readable=True)
                out.append(row)
        return out

    def _files_home(self, jb: Any, root: Path, r: int, rsel: str) -> str:
        """/jsonl: the two areas side by side, each with what it holds and its own search."""
        records = [f for f in jb.list_files(root, "") if not is_evidence(f["path"])]
        hosts = sorted({f["path"].split("/")[0] for f in records if "/" in f["path"]}, key=str.lower)
        rec_pane = (
            "<div class='pane'><h2>Parsed records</h2>"
            f"<p>{RECORDS_WHAT}</p>"
            f"<p class='muted'>{len(records):,} JSONL files · {_e(jb.human_size(sum(f['size'] for f in records)))}"
            + (f" · {len(hosts)} host{'' if len(hosts) == 1 else 's'}" if hosts else "") + "</p>"
            f"<form action='jsonl'>{rsel}<label>Search the records (every word; \"exact text\"; -exclude; a OR b; ( ); not case-sensitive)"
            "<input name='q' size='40' required></label><button>Search</button></form>"
            "<ul>"
            f"<li><a href='jsonl?{_e(self._q(r, rsel, kind='jsonl'))}'>Every JSONL file in one list</a></li>"
            f"<li><a href='jsonl?{_e(self._q(r, rsel, view='records'))}'>Browse them folder by folder</a> "
            "<span class='muted'>(also the parsers' CSV and text files, the timeline, the summary)</span></li>"
            + "".join(f"<li><a href='jsonl?{_e(self._q(r, rsel, dir=h))}'>{_e(h)}</a></li>" for h in hosts)
            + "</ul></div>")
        return self.page("Case files", (
            self._tabs(r, rsel, "home") + "<h1>Case files</h1><p class='muted'>What theramin wrote for "
            f"{_e(str(root))}: search the results as text, or open them folder by folder. The files copied from the disk "
            f"(the Artifact zips) are on the <a href='{_e(self._evidence_href(r, rsel))}'>Evidence files</a> page.</p>"
            f"<div class='panes'>{rec_pane}</div>"
            + ("" if self.secret_files else f"<p class='muted'>{_e(SECRET_LISTED)}</p>")))

    def _evidence_page(self, jb: Any, root: Path, r: int, rsel: str, find: str) -> str:
        """/evidence (or /jsonl?view=evidence): every host's evidence zips; find= a name or path fragment in all of them
        at once."""
        zips = self._evidence_zips(jb, root)
        form = (f"<form action='evidence'>{rsel}<label>Find a file by name or "
                f"path in every zip (e.g. Security.evtx, Prefetch/, NTUSER.DAT)<input name='find' value='{_e(find)}' size='50'"
                " required></label><button>Find</button>"
                + (f"<a href='{_e(self._evidence_href(r, rsel))}'>clear</a>" if find else "") + "</form>")
        parts = [self._tabs(r, rsel, "evidence"), "<h1>Evidence files</h1>", form]
        if find:
            rows, total, cut = [], 0, False
            for z in zips:
                if not z["readable"]:
                    continue
                zf = jb.open_zip(root / z["rel"])
                if zf is None:
                    continue
                with zf:
                    found, more = jb.zip_find(zf, "", find, limit=EVIDENCE_FIND_LIMIT)
                cut |= more
                for f in found:
                    total += 1
                    secret = z["secret"] or self._secret_refused(Path(f["path"]))
                    if secret:
                        cell, dl = f"<span class='muted'>{_e(f['path'])}</span> <span class='warn'>credentials</span>", ""
                    else:
                        cell = f"<a href='jsonl?{_e(self._q(r, rsel, zip=z['rel'], member=f['path']))}'><b>{_e(f['path'])}</b></a>"
                        dl = f"<a href='download?{_e(self._q(r, rsel, zip=z['rel'], member=f['path']))}'>download</a>"
                    rows.append(f"<tr><td class='nw'>{_e(z['host'])}</td><td class='nw'>{_e(z['name'])}</td>"
                                f"<td class='brk'>{cell}</td><td class='nw'>{_e(jb.human_size(f['size']))}</td>"
                                f"<td class='nw'>{dl}</td></tr>")
            parts.append(f"<h2>Files whose path contains “{_e(find)}” · {total:,}{'+ (each zip’s first ' + format(EVIDENCE_FIND_LIMIT, ',') + ')' if cut else ''}</h2>"
                         "<div class='scroll'><table><thead><tr><th>Host</th><th>Zip</th><th>File</th><th>Size</th><th></th></tr>"
                         f"</thead><tbody>{''.join(rows) or '<tr><td colspan=5 class=muted>No file matches.</td></tr>'}</tbody></table></div>")
        rows = []
        for z in zips:
            name = (f"<span class='muted'>{_e(z['name'])}</span> <span class='warn'>credentials</span>" if z["secret"] else
                    f"<a href='jsonl?{_e(self._q(r, rsel, zip=z['rel']))}'><b>{_e(z['name'])}</b></a>")
            if not z["readable"]:
                name += " <span class='warn'>not a readable zip</span>"
            extra = []
            if z["manifest"]:
                extra.append(f"<a href='jsonl?{_e(self._q(r, rsel, file=z['manifest']))}'>manifest</a>")
            if not z["secret"]:
                extra.append(f"<a href='download?{_e(self._q(r, rsel, file=z['rel']))}'>download the zip</a>")
            rows.append(f"<tr><td class='nw'>{_e(z['host'])}</td><td class='nw'>{name}</td><td>{_e(z['holds'])}</td>"
                        f"<td class='nw'>{z['files']:,}</td><td class='nw'>{_e(jb.human_size(z['unzipped']))}</td>"
                        f"<td class='nw'>{_e(jb.human_size(z['size']))}</td><td class='nw'>{' · '.join(extra)}</td></tr>")
        parts.append("<h2>Zips · " + f"{len(zips)}</h2>" + (
            "<div class='scroll'><table><thead><tr><th>Host</th><th>Zip</th><th>Holds</th><th>Files</th><th>Unzipped</th>"
            f"<th>Zipped</th><th></th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>" if zips else
            "<p class='muted'>No evidence zips in this case: they are written by the artifacts step of options 2 and 3 "
            "(Artifact/files_<HOST>.zip, registry_<HOST>.zip).</p>"))
        parts.append("<p class='muted'>Each zip is read where it is, never unpacked: a file opens from its first 2 MB and "
                     "downloads straight out of the zip. The manifest gives each file's path on the volume, its time (UTC) "
                     "and the SHA-256 of the file as it was read.</p>"
                     + ("" if self.secret_files else f"<p class='muted'>{_e(SECRET_LISTED)}</p>"))
        return self.page("Evidence files", "".join(parts))

    def _q(self, r: int, rsel: str, **kw) -> str:
        return urlencode({**kw, **({"r": r} if rsel else {})})

    def _evidence_href(self, r: int, rsel: str, **kw) -> str:
        """The Evidence files page (its own, /evidence), with these parameters."""
        q = self._q(r, rsel, **kw)
        return "evidence" + (f"?{q}" if q else "")

    def _file_row(self, jb: Any, root: Path, r: int, rsel: str, f: dict, label: str) -> str:
        secret = self._secret_refused(root / f["path"])
        opens = self._q(r, rsel, zip=f["path"]) if jb.is_zip(Path(f["path"])) else self._q(r, rsel, file=f["path"])
        name = (f"<span class='muted'>{_e(label)}</span> <span class='warn'>credentials</span>" if secret
                else f"<a href='jsonl?{_e(opens)}'><b>{_e(label)}</b></a>"
                + (" <span class='muted'>(zip: open to browse it)</span>" if jb.is_zip(Path(f["path"])) else ""))
        dl = "" if secret else f"<a href='download?{_e(self._q(r, rsel, file=f['path']))}'>download</a>"
        return (f"<tr><td class='brk'>{name}</td><td class='nw'>{_e(jb.human_size(f['size']))}</td><td class='nw'>"
                f"{_e(time.strftime('%Y-%m-%d %H:%M', time.gmtime(f['mtime'])))}</td><td class='nw'>{dl}</td></tr>")

    def _folder_page(self, jb: Any, root: Path, r: int, rsel: str, under: str, name: str) -> str:
        where = f"{root}/{under}".rstrip("/")
        area = "evidence" if is_evidence(under) else "records"
        crumbs = [f"<a href='{_e(self._evidence_href(r, rsel))}'>Evidence files</a>" if area == "evidence" else
                  f"<a href='jsonl?{_e(self._q(r, rsel, view='records'))}'>{_e(root.name)}</a>"]
        acc = []
        for part in [x for x in under.split("/") if x]:
            acc.append(part)
            crumbs.append(f"<a href='jsonl?{_e(self._q(r, rsel, dir='/'.join(acc)))}'>{_e(part)}</a>")
        if name:
            found, cut = jb.find_files(root, under, name)
            rows = [self._file_row(jb, root, r, rsel, f, f["path"]) for f in found]
            listing = (f"<h2>Files whose path contains “{_e(name)}” · {len(found):,}{'+ (the first ' + format(len(found), ',') + ')' if cut else ''}"
                       f" · <a href='jsonl?{_e(self._q(r, rsel, dir=under))}'>clear</a></h2>")
            folders_html = ""
        else:
            listed = jb.list_folder(root, under) or {"folders": [], "files": []}
            if area == "records":  # the Artifact folders are the Evidence files page's
                listed = {**listed, "folders": [d for d in listed["folders"] if not is_evidence(d["path"])]}
            rows = [self._file_row(jb, root, r, rsel, f, f["name"]) for f in listed["files"]]
            folders_html = "".join(
                f"<li><a href='jsonl?{_e(self._q(r, rsel, dir=d['path']))}'>{_e(d['name'])}/</a></li>"
                for d in listed["folders"])
            folders_html = (f"<h2>Folders · {len(listed['folders'])}</h2><ul class='cols'>{folders_html}</ul>"
                            if listed["folders"] else "")
            listing = (f"<h2>Files · {len(listed['files'])} · "
                       f"{_e(jb.human_size(sum(f['size'] for f in listed['files'])))}</h2>")
        dir_in = f"<input type='hidden' name='dir' value='{_e(under)}'>"
        return self.page("Evidence files" if area == "evidence" else "Parsed records", (
            self._tabs(r, rsel, area)
            + f"<h1>{'Evidence files' if area == 'evidence' else 'Parsed records'}</h1><p>{' / '.join(crumbs)}</p>"
            f"<p class='muted'>Every file under {_e(where)}. Text files open page by page, a zip opens like a folder; any "
            "file downloads."
            + ("" if area == "evidence" else
               f" · <a href='jsonl?{_e(self._q(r, rsel, kind='jsonl', dir=under) if under else self._q(r, rsel, kind='jsonl'))}'>"
               "every .jsonl file in one list</a>") + "</p>"
            + ("" if self.secret_files else f"<p class='muted'>{_e(SECRET_LISTED)}</p>")
            + f"<h2>Search the text files {'in this folder' if under else 'of the whole case'}"
            + ("" if area == "evidence" else " <span class='muted'>(not the evidence zips)</span>")
            + f"</h2><form action='jsonl'>{rsel}"
            f"{dir_in}<label>Text (every word; \"exact text\"; -exclude; a OR b; ( ); not case-sensitive)<input name='q' size='60' required>"
            "</label><button>Search</button></form>"
            f"<form action='jsonl'>{rsel}{dir_in}<label>File path contains<input name='name' value='{_e(name)}' size='40'>"
            "</label><button>Find</button></form>"
            + folders_html + listing
            + "<div class='scroll'><table><thead><tr><th>File</th><th>Size</th><th>Modified (UTC)</th><th></th></tr></thead>"
            f"<tbody>{''.join(rows) or '<tr><td colspan=4 class=muted>No files.</td></tr>'}</tbody></table></div>"))

    def _manifest_entry(self, zpath: Path, member: str) -> Optional[dict]:
        """A member's line in an th_artifact_copy.py manifest beside its zip (files_/registry_<HOST>-manifest.jsonl, or
        the old Files-/Registry-manifest.jsonl), if any."""
        for man in sorted(zpath.parent.glob("*-manifest.jsonl")):
            try:
                with open(man, encoding="utf-8") as f:
                    for line in f:
                        if json.dumps(member)[1:-1] in line and f'"{zpath.name}"' in line:
                            rec = json.loads(line)
                            if rec.get("path") == member and rec.get("zip") == zpath.name:
                                return rec
            except (OSError, ValueError):
                continue
        return None

    def _zip_page(self, jb: Any, root: Path, r: int, rsel: str, q: dict) -> tuple[int, str]:
        rel = q["zip"]
        zpath = jb.any_file(root, rel)
        if zpath is None or not jb.is_zip(zpath):
            return 404, self.page("Case files", "<p class='warn'>Not a zip file in this case.</p>")
        if self._secret_refused(zpath):
            return 403, self.page("Case files", _SECRET_NOTE)
        zf = jb.open_zip(zpath)
        if zf is None:
            return 200, self.page("Case files", f"<h1 class='brk'>{_e(rel)}</h1><p class='warn'>Not a readable zip file.</p>"
                                  f"<p><a href='download?{_e(self._q(r, rsel, file=rel))}'>Download it</a></p>")
        with zf:
            folder = rel.rpartition("/")[0]
            # an evidence zip starts from the Evidence files page, any other from its folder
            crumbs = [f"<a href='{_e(self._evidence_href(r, rsel))}'>Evidence files</a>" if is_evidence(rel) else
                      f"<a href='jsonl?{_e(self._q(r, rsel, dir=folder))}'>{_e(folder or root.name)}</a>",
                      f"<a href='jsonl?{_e(self._q(r, rsel, zip=rel))}'>{_e(zpath.name)}</a>"]
            if "member" in q:
                info = jb.zip_member(zf, q["member"])
                if info is None:
                    return 404, self.page("Case files", "<p class='warn'>Not a file in this zip.</p>")
                if self._secret_refused(Path(info.filename)):
                    return 403, self.page("Case files", _SECRET_NOTE)
                return 200, self._zip_member_page(jb, r, rsel, rel, zpath, zf, info, crumbs)
            under = q.get("in", "").strip("/")
            acc = []
            for part in [x for x in under.split("/") if x]:
                acc.append(part)
                crumbs.append(f"<a href='jsonl?{_e(self._q(r, rsel, zip=rel, **{'in': '/'.join(acc)}))}'>{_e(part)}</a>")
            name = q.get("name", "")
            every = not name and q.get("all") == "1"
            prefix = under + "/" if under else ""
            one_folder = f"<a href='jsonl?{_e(self._q(r, rsel, zip=rel, **{'in': under}))}'>"
            if name:
                found, cut = jb.zip_find(zf, under, name)
                files, folders = found, []
                head = (f"<h2>Files whose path contains “{_e(name)}” · {len(found):,}{'+' if cut else ''} · "
                        f"{one_folder}clear</a></h2>")
            elif every:
                # Every file below this folder, its path from here, in one list
                found, cut = jb.zip_find(zf, under, "", limit=jb.ZIP_ALL_LIMIT)
                files, folders = found, []
                head = (f"<h2>Every file {'below ' + _e(under) if under else 'in the zip'}, all folders · {len(found):,}"
                        f"{' (the first ' + format(len(found), ',') + ')' if cut else ''} · "
                        f"{_e(jb.human_size(sum(f['size'] for f in found)))} · {one_folder}one folder at a time</a></h2>")
            else:
                listed = jb.zip_folder(zf, under)
                files, folders = listed["files"], listed["folders"]
                head = f"<h2>Files · {len(files)} · {_e(jb.human_size(sum(f['size'] for f in files)))}</h2>"
                if folders:
                    below = sum(1 for i in zf.infolist() if not i.is_dir() and i.filename.startswith(prefix))
                    head = (f"<p><a href='jsonl?{_e(self._q(r, rsel, zip=rel, all='1', **{'in': under}))}'>Every file "
                            f"in all folders {'below this one' if under else 'of the zip'}, in one list · {below:,}</a></p>"
                            + head)
            rows = []
            for f in files:
                label = f["path"] if name else f["path"][len(prefix):] if every else f["name"]
                if self._secret_refused(Path(f["path"])):
                    cell, dl = f"<span class='muted'>{_e(label)}</span> <span class='warn'>credentials</span>", ""
                else:
                    cell = f"<a href='jsonl?{_e(self._q(r, rsel, zip=rel, member=f['path']))}'><b>{_e(label)}</b></a>"
                    dl = f"<a href='download?{_e(self._q(r, rsel, zip=rel, member=f['path']))}'>download</a>"
                rows.append(f"<tr><td class='brk'>{cell}</td><td class='nw'>{_e(jb.human_size(f['size']))}</td>"
                            f"<td class='nw'>{_e(time.strftime('%Y-%m-%d %H:%M', time.localtime(f['mtime'])))}</td>"
                            f"<td class='nw'>{dl}</td></tr>")
            folders_html = "".join(f"<li><a href='jsonl?{_e(self._q(r, rsel, zip=rel, **{'in': d['path']}))}'>{_e(d['name'])}/</a></li>"
                                   for d in folders)
            total = sum(i.file_size for i in zf.infolist())
            in_in = f"<input type='hidden' name='zip' value='{_e(rel)}'><input type='hidden' name='in' value='{_e(under)}'>"
            return 200, self.page(f"Case files: {zpath.name}", (
                self._tabs(r, rsel, "evidence" if is_evidence(rel) else "records")
                + (f"<p class='muted'>{_e(EVIDENCE_ZIPS[kind])}</p>" if (kind := _artifact_copy().zip_kind(zpath.name))
                   and is_evidence(rel) else "")
                + f"<h1 class='brk'>{_e(zpath.name)}</h1><p>{' / '.join(crumbs)}</p><p class='muted'>"
                f"{len(zf.infolist()):,} files, {_e(jb.human_size(total))} unzipped, {_e(jb.human_size(zpath.stat().st_size))}"
                " zipped. Read inside the zip, never unpacked: a file opens from its first 2 MB, downloads straight out of "
                f"the zip. Times are the zip's (no time zone; its manifest has them in UTC). · "
                f"<a href='download?{_e(self._q(r, rsel, file=rel))}'>download the whole zip</a></p>"
                f"<form action='jsonl'>{'' if not rsel else rsel}{in_in}<label>File path contains"
                f"<input name='name' value='{_e(name)}' size='40'></label><button>Find</button></form>"
                + (f"<h2>Folders · {len(folders)}</h2><ul class='cols'>{folders_html}</ul>" if folders else "")
                + head + "<div class='scroll'><table><thead><tr><th>File</th><th>Size</th><th>Modified</th><th></th></tr>"
                f"</thead><tbody>{''.join(rows) or '<tr><td colspan=4 class=muted>No files.</td></tr>'}</tbody></table></div>"))

    def _zip_member_page(self, jb: Any, r: int, rsel: str, rel: str, zpath: Path, zf: Any, info: Any, crumbs: list) -> str:
        man = self._manifest_entry(zpath, info.filename)
        facts = [f"{info.file_size:,} bytes ({info.compress_size:,} zipped)"]
        if man:
            facts += [f"from {man.get('source')}", f"modified {man.get('mtime')}", f"SHA-256 {man.get('sha256')}"]
        k, body, cut = jb.zip_view(zf, info)
        what = {"text": "Text", "utf16": "UTF-16 text"}.get(k)
        note = (f"{what}" + (f", the first {jb.human_size(jb.ZIP_VIEW_BYTES)}: download it for the rest" if cut else "")
                if what else f"Binary: the first {jb.HEX_BYTES:,} bytes")
        inner = info.filename.rpartition("/")[0]
        return self.page(f"Case files: {info.filename.rpartition('/')[2]}", (
            self._tabs(r, rsel, "evidence" if is_evidence(rel) else "records")
            + f"<h1 class='brk'>{_e(info.filename)}</h1><p>{' / '.join(crumbs)}</p>"
            f"<p class='muted'>{_e(' · '.join(facts))}</p>"
            f"<p><a href='download?{_e(self._q(r, rsel, zip=rel, member=info.filename))}'>Download</a> · "
            f"<a href='jsonl?{_e(self._q(r, rsel, zip=rel, **{'in': inner}))}'>its folder</a></p>"
            f"<p class='muted'>{_e(note)}</p><pre class='brk'>{_e(body)}</pre>"))

    def _file_page(self, jb: Any, root: Path, r: int, rel: str, path: Path, k: str) -> str:
        rsel = len(self.roots()) > 1
        st = path.stat()
        facts = [f"{st.st_size:,} bytes", f"modified {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(st.st_mtime))} UTC"]
        folder = rel.rpartition("/")[0]
        head = (self._tabs(r, "x" if rsel else "", "evidence" if is_evidence(rel) else "records")
                + f"<h1 class='brk'>{_e(rel)}</h1><p class='muted'>{_e(' · '.join(x for x in facts if x))}</p>"
                f"<p><a href='download?{_e(self._q(r, rsel, file=rel))}'>Download</a> · "
                f"<a href='jsonl?{_e(self._q(r, rsel, dir=folder))}'>its folder</a></p>")
        if is_png(path):
            return self.page(f"Case files: {path.name}", head + f"<p><a href='image?{_e(self._q(r, rsel, file=rel))}'>"
                             f"<img src='image?{_e(self._q(r, rsel, file=rel))}' alt='{_e(path.name)}' "
                             "style='max-width:100%;height:auto;image-rendering:pixelated'></a></p>")
        if k == "utf16":
            body, cut = jb.read_utf16(path)
            return self.page(f"Case files: {path.name}", head + "<p class='muted'>UTF-16 text"
                             + (f", the first {jb.human_size(jb.UTF16_VIEW_BYTES)}" if cut else "") + "</p>"
                             f"<pre class='brk'>{_e(body)}</pre>")
        return self.page(f"Case files: {path.name}", head + f"<p class='muted'>Binary: the first {jb.HEX_BYTES:,} bytes</p>"
                         f"<pre>{_e(jb.hex_preview(path))}</pre>")

    def image(self, q: dict) -> tuple[int, Any]:
        """(200, a PNG file's path) or (status, a message) for /image?file=: a file in the case that is a PNG by its
        signature (the RDP bitmap cache's pages and tiles), shown in the page, never anything else."""
        jb = _jsonl()
        root, _, _ = self._root(q)
        path = jb.any_file(root, q.get("file", "")) if root is not None else None
        if path is None or not is_png(path):
            return 404, "Not a PNG image in this case.\n"
        if self._secret_refused(path):
            return 403, "Credential material.\n"
        return 200, path

    def download(self, q: dict) -> tuple[int, Any]:
        """(200, the file's path) or (status, a message) for /download?file=."""
        jb = _jsonl()
        root, _, _ = self._root(q)
        refused = "Credential material: the server was started without --secret-files.\n"
        if "zip" in q:
            zpath = jb.any_file(root, q["zip"]) if root is not None else None
            if zpath is None or not jb.is_zip(zpath):
                return 404, "Not a zip file in this case.\n"
            if self._secret_refused(zpath) or self._secret_refused(Path(q.get("member", ""))):
                return 403, refused
            zf = jb.open_zip(zpath)
            info = jb.zip_member(zf, q.get("member", "")) if zf is not None else None
            if info is None:
                if zf is not None:
                    zf.close()
                return 404, "Not a file in this zip.\n"
            return 200, (zf, info)
        path = jb.any_file(root, q.get("file", "")) if root is not None else None
        if path is None:
            return 404, "Not a file in this case.\n"
        if self._secret_refused(path):
            return 403, refused
        return 200, path

    def _jsonl_list(self, root: Path, r: int, rsel: str, under: str, name: str) -> str:
        jb = _jsonl()
        listed = [f for f in jb.list_files(root, under) if is_evidence(under) or not is_evidence(f["path"])]
        if name:
            listed = [f for f in listed if name.lower() in f["path"].lower()]
        where = f"{root}/{under}".rstrip("/")
        rows = []
        for f in listed:
            folder, _, base = f["path"].rpartition("/")
            fq = urlencode({"file": f["path"], **({"r": r} if rsel else {})})
            dq = urlencode({"dir": folder, "kind": "jsonl", **({"r": r} if rsel else {})})
            rows.append(f"<tr><td><a href='jsonl?{_e(dq)}'>{_e(folder or '.')}</a></td><td><a href='jsonl?{_e(fq)}'>"
                        f"<b>{_e(base)}</b></a></td><td class='nw'>{_e(jb.human_size(f['size']))}</td><td class='nw'>"
                        f"{_e(time.strftime('%Y-%m-%d %H:%M', time.gmtime(f['mtime'])))}</td></tr>")
        total = sum(f["size"] for f in listed)
        up = ""
        if under:
            parent = under.rpartition("/")[0]
            up = (f" · <a href='jsonl?{_e(urlencode({'dir': parent, 'kind': 'jsonl', **({'r': r} if rsel else {})}))}'>up a folder</a>"
                  if parent else f" · <a href='jsonl?{_e(urlencode({'kind': 'jsonl', **({'r': r} if rsel else {})}))}'>the whole case</a>")
        return self.page("JSONL files", (
            self._tabs(r, rsel, "records") + f"<h1>Every JSONL file</h1><p class='muted'>Every .jsonl file under {_e(where)}: what the parsers wrote and "
            "Normalized/ as written. Open one to read it page by page, or search them as text"
            f" · <a href='jsonl{'?r=' + str(r) if rsel else ''}'>every file, folder by folder</a></p>"
            f"<h2>Search {'this folder' if under else 'every file'}</h2><form action='jsonl'>{rsel}"
            f"<input type='hidden' name='dir' value='{_e(under)}'><label>Text (every word; \"exact text\"; -exclude; a OR b; ( ); "
            "not case-sensitive)<input name='q' size='60' required></label><button>Search</button></form>"
            f"<h2>Files · {len(listed)} · {_e(jb.human_size(total))}{up}</h2><form action='jsonl'>{rsel}"
            + (f"<input type='hidden' name='dir' value='{_e(under)}'>" if under else "")
            + "<input type='hidden' name='kind' value='jsonl'>"
            + f"<label>File path contains<input name='name' value='{_e(name)}' size='40'></label><button>Show</button></form>"
            "<div class='scroll'><table><thead><tr><th>Folder</th><th>File</th><th>Size</th><th>Modified (UTC)</th></tr></thead>"
            f"<tbody>{''.join(rows) or '<tr><td colspan=4 class=muted>No .jsonl files.</td></tr>'}</tbody></table></div>"))

    def _jsonl_scan(self, jb: Any, root: Path, r: int, rsel: str, files: list[Path], rels: list[str],
                    scope: tuple[str, str], text: str, at: Optional[str]) -> str:
        start = jb.Cursor.parse(at)
        res = jb.scan(files, text, start)
        kind, target = scope
        base = {kind: target, **({"q": text} if text else {}), **({"r": r} if rsel else {})}
        many = kind == "dir"
        rows = []
        for m in res["matches"]:
            rel = rels[m["file"]]
            fq = urlencode({"file": rel, **({"r": r} if rsel else {})})
            rows.append("<tr>" + (f"<td><a href='jsonl?{_e(fq)}'>{_e(rel)}</a></td>" if many else "")
                        + f"<td class='nw'>{m['line']:,}</td><td><details><summary>{_e(jb.preview(m['text']))}</summary>"
                        f"<pre>{_e(jb.pretty(m['text']))}</pre></details></td></tr>")
        nxt = res["next"]
        where = (f"line {start.line:,}" if not many else f"file {start.file + 1} of {len(files)}, line {start.line:,}")
        status = (f"{len(res['matches'])} {'match' if text else 'line'}{'' if len(res['matches']) == 1 else ('es' if text else 's')}"
                  f" from {where} · {jb.human_size(res['scanned'])} read")
        if res["stopped"]:
            status += f" · stopped after {jb.SCAN_SECONDS:g} s"
        nav = []
        if start.file or start.offset:
            nav.append(f"<a href='jsonl?{_e(urlencode(base))}'>‹ from the start</a>")
        if nxt is not None:
            nav.append(f"<a href='jsonl?{_e(urlencode({**base, 'at': nxt.text()}))}'>"
                       f"{'continue searching' if res['stopped'] and not res['matches'] else 'next'} ›</a>")
        else:
            nav.append("<span class='muted'>end of " + ("the files" if many else "the file") + "</span>")
        title = target if kind == "file" else (f"{target} (every text file in it)" if target else "Every text file in the case")
        hidden = f"<input type='hidden' name='{kind}' value='{_e(target)}'>" + rsel
        area = "evidence" if is_evidence(target) else "records"
        return self.page(f"JSONL: {title}", (
            self._tabs(r, rsel, area) + f"<h1>{_e(title)}</h1><p class='muted'>{_e(str(root))} · {len(files)} file{'' if len(files) == 1 else 's'}"
            + (f" · <a href='download?{_e(urlencode({'file': target, **({'r': r} if rsel else {})}))}'>download</a>"
               f" · <a href='jsonl?{_e(urlencode({'dir': target.rpartition('/')[0], **({'r': r} if rsel else {})}))}'>its folder</a>"
               if kind == "file" else "")
            + f" · <a href='jsonl?{_e(self._q(r, rsel, view=area))}'>{'evidence files' if area == 'evidence' else 'parsed records'}</a></p>"
            f"<form action='jsonl'>{hidden}<label>Text (every word; \"exact text\"; -exclude; a OR b; ( ); not case-sensitive)"
            f"<input name='q' value='{_e(text)}' size='60'{' required' if many else ''}></label><button>Search</button>"
            + (f"<a href='jsonl?{_e(urlencode({kind: target, **({'r': r} if rsel else {})}))}'>clear</a>" if text and not many else "")
            + "</form>"
            f"<p class='muted'>{_e(status)}</p><p>{' · '.join(nav)}</p>"
            "<div class='scroll'><table><thead><tr>" + ("<th>File</th>" if many else "") + "<th>Line</th><th>Record</th></tr>"
            f"</thead><tbody>{''.join(rows) or '<tr><td colspan=3 class=muted>Nothing on this page.</td></tr>'}</tbody></table></div>"
            f"<p>{' · '.join(nav)}</p>"))

    def record(self, doc_id: str) -> tuple[int, dict]:
        """(status, the record with this doc_id, every column), from any of the case's databases."""
        if not re.fullmatch(r"[0-9a-f]{40}", doc_id or ""):
            return 400, {"error": "doc_id: 40 hex characters"}
        if self.asker:
            case = self.asker.case
        else:
            case = self.__dict__.get("_case") or _mcp().Case(self.paths)
            self._case = case
        result, err = _mcp().call_tool(case, "get_records", {"doc_ids": [doc_id]})
        if err:
            return 500, result
        if not result["records"]:
            return 404, {"error": f"No record {doc_id} in {', '.join(map(str, case.dbs))}"}
        return 200, result["records"][0]

    def search(self, q: dict, filters: list[str]) -> tuple[int, str]:
        """/search: the records of this server's DuckDB files (their Cases) in ClickHouse (clickhouse_search.py)."""
        from theramin_core.core import clickhouse_search as cs
        text = q.get("q", "")
        start, end = parse_time(q.get("from", "")), parse_time(q.get("to", ""))
        try:
            page = max(1, int(q.get("page") or 1))
        except ValueError:
            page = 1
        sort, desc = cs.sort_order(q.get("sort", ""), q.get("dir", ""))
        # in the links: nothing for the default (time, newest first); time oldest first is dir=asc
        state = {"q": text, "f": filters, "from": q.get("from", ""), "to": q.get("to", ""),
                 "sort": "" if (sort, desc) == ("time", True) else sort,
                 "dir": ("" if desc else "asc") if sort == "time" else ("desc" if desc else "")}

        def link(path: str = "search", **change) -> str:
            st = {**state, **change}
            pairs = [(k, v) for k, v in st.items() if k != "f" and v not in ("", None)]
            pairs += [("f", f) for f in st["f"]]
            return f"{path}?{urlencode(pairs)}"

        form = (f"<form action='search'><label>Text (every word; \"exact text\"; -exclude; a OR b; ( ))<input name='q' size='60' "
                f"value='{_e(text)}' autofocus></label>" + time_field("from", "From (UTC)", state["from"])
                + time_field("to", "To (UTC)", state["to"])
                + "".join(f"<input type='hidden' name='f' value='{_e(f)}'>" for f in filters)
                + "".join(f"<input type='hidden' name='{k}' value='{_e(state[k])}'>" for k in ("sort", "dir") if state[k])
                + "<button>Search</button></form>")
        chips = "".join(f"<a class='chip' href='{_e(link(f=[x for x in filters if x != f]))}' title='Remove'>"
                        f"{_e(f.lstrip('-').replace(':', ' = ', 1) if not f.startswith('-') else f[1:].replace(':', ' ≠ ', 1))} ✕</a>"
                        for f in filters)
        if state["from"] or state["to"]:
            chips += f"<a class='chip' href='{_e(link(**{'from': '', 'to': ''}))}'>time range ✕</a>"
        self.refresh()  # a case processed since this started
        cases = self.ch_cases()
        pivots = self.pivot_forms()
        parts = [f"<h1>Search <span class='muted'>· {_e(', '.join(cases))} on ClickHouse</span></h1>", form,
                 (f"<details class='pivots'{'' if text or filters or start or end else ' open'}><summary>Pivots: around a time, "
                  f"a file (DuckDB)</summary>{pivots}</details>" if pivots else ""),
                 f"<p>{chips}</p>" if chips else ""]
        try:
            r = cs.search(self.ch, cases, text, filters, start, end, page, sort=sort, desc=desc)
        except cs.ClickHouseError as exc:
            return 502, self.page("Search", "".join(parts) + f"<p class='warn'>ClickHouse: {_e(exc)}</p>")
        span = f" · {_e(_iso(r['first']))} .. {_e(_iso(r['last']))} UTC" if r["first"] else ""
        no_time = f" · {r['no_time']:,} without a time" if r["no_time"] else ""
        parts.append(f"<p><b>{r['total']:,}</b> records{span}{no_time} <span class='muted'>· {r['seconds']} s</span>"
                     + (f" · <a href='{_e(link('search.csv'))}'>CSV</a>" if r["total"] else "") + "</p>")
        if r["histogram"]:
            top = max(n for _, n, _ in r["histogram"]) or 1
            bars = "".join(
                f"<a class='bar' href='{_e(link(**{'from': _iso(b), 'to': _iso(e), 'page': ''}))}' "
                f"title='{_e(_iso(b))}: {n:,}'><span style='height:{max(2 if n else 0, round(100 * n / top))}%'></span></a>"
                for b, n, e in r["histogram"])
            parts.append(f"<div class='hist'>{bars}</div><p class='muted'>per {_e(r['interval'])}; a bar narrows to its "
                         f"time range</p>")
        side = []
        for field, values in r["facets"].items():
            if not values:
                continue
            items = "".join(
                f"<li><a href='{_e(link(f=filters + [f'{field}:{v}'], page=''))}'>{_e(v or '(empty)')}</a> "
                f"<span class='muted'>{n:,}</span> <a class='muted' title='Exclude' "
                f"href='{_e(link(f=filters + [f'-{field}:{v}'], page=''))}'>⊖</a></li>" for v, n in values)
            side.append(f"<h3>{_e(field)}</h3><ul>{items}</ul>")
        rows_html = []
        for ts, no_t, host, atype, level, user, msg, src, doc_id, case in r["rows"]:
            t = parse_time(str(ts)) if not no_t else None
            pre = self.case_link(case)  # "" for this case's own pages; cases/<folder>/ from the list of cases
            # The pivots know a host by computer_name (else the database's folder): no link for a name they don't
            links = (f"<a href='{_e(pre + 'time?' + urlencode({'host': host, 't': _iso(t), 'w': 5}))}'>±5 min</a> "
                     if t and pre is not None and (pre or host in self.hosts) else "")
            links += (f"<a class='reclink' data-title='{_e(f'{host} · {atype} · {_iso(t) if t else doc_id}')}' "
                      f"href='{_e(pre + 'record?' + urlencode({'doc_id': doc_id}))}'>record</a>"
                      + (f" · <a href='{_e(pre)}'>{_e(case)}</a>" if pre else "") if pre is not None else _e(case))
            rows_html.append(
                f"<tr><td class='nw'>{_e(_iso(t)) if t else '—'}<br><span class='muted'>{links}</span></td>"
                f"<td><a href='{_e(link(f=filters + [f'host:{host}'], page=''))}'>{_e(host)}</a></td>"
                f"<td><a href='{_e(link(f=filters + [f'artifact_type:{atype}'], page=''))}'>{_e(atype)}</a>"
                + (f"<br><span class='muted'>{_e(level)}</span>" if level else "") + f"</td><td>{_e(user)}</td>"
                f"<td>{_e(msg)}<br><span class='muted'>{_e(src)}</span></td></tr>")
        pages = (r["total"] + r["per_page"] - 1) // r["per_page"]
        nav = (f"<p>" + (f"<a href='{_e(link(page=page - 1))}'>‹ previous</a> " if page > 1 else "")
               + f"rows {(page - 1) * r['per_page'] + 1:,}–{min(page * r['per_page'], r['total']):,} of {r['total']:,}"
               + (f" <a href='{_e(link(page=page + 1))}'>next ›</a>" if page < pages else "") + "</p>") if r["total"] else ""
        def head(key: str, label: str) -> str:
            """A column header sorting the whole result in ClickHouse: ascending, then descending, then the default
            (time, newest first); Time itself: oldest first, then back to newest first."""
            now = (sort, desc)
            if key == "time":
                nxt = {"sort": "time", "dir": "asc"} if now == ("time", True) else {"sort": "", "dir": ""}
            elif now == (key, False):
                nxt = {"sort": key, "dir": "desc"}
            elif now == (key, True):
                nxt = {"sort": "", "dir": ""}
            else:
                nxt = {"sort": key, "dir": ""}
            on = now[0] == key
            mark = (" ▼" if now[1] else " ▲") if on else ""
            aria = ("descending" if now[1] else "ascending") if on else "none"
            return (f"<th aria-sort='{aria}'><a href='{_e(link(page='', **nxt))}' title='Sort every result by this column "
                    f"(again: the other way)'>{_e(label)}<span class='sortmark'>{mark}</span></a></th>")

        heads = "".join(head(k, label) for k, label in (("time", "Time (UTC)"), ("host", "Host"), ("type", "Type"),
                                                         ("user", "User"), ("message", "Message · source")))
        table = (f"<div class='scroll'><table class='resizable' data-key='search' data-sort='server'><thead><tr>{heads}"
                 f"</tr></thead><tbody>{''.join(rows_html)}</tbody></table></div>{RESIZE_SCRIPT}" if rows_html
                 else "<p class='muted'>No records.</p>")
        sql = (f"<details><summary>SQL</summary><pre>{_e('where ' + r['where'])}\n\n{_e(json.dumps(r['params'], indent=1))}"
               "</pre></details>")
        parts.append(f"<div class='results'><aside>{''.join(side)}</aside><section>{nav}{table}{nav}{sql}</section></div>")
        return 200, self.page(f"Search: {text}" if text else "Search", "".join(parts))

    def case_link(self, case: str) -> Optional[str]:
        """The relative link prefix of a search row's case: "" here (one case's own server)."""
        return ""

    def ch_cases(self) -> list[str]:
        """The ClickHouse Case of each DuckDB file served: its name without .duckdb (th_postprocess.py's load)."""
        from theramin_core.core import clickhouse_search as cs
        return sorted({cs.case_name(db) for db in self.dbs})

    def search_csv(self, q: dict, filters: list[str]) -> tuple[int, bytes]:
        from theramin_core.core import clickhouse_search as cs
        try:
            sort, desc = cs.sort_order(q.get("sort", ""), q.get("dir", ""))
            return 200, cs.export_csv(self.ch, self.ch_cases(), q.get("q", ""), filters,
                                      parse_time(q.get("from", "")), parse_time(q.get("to", "")),
                                      sort=sort, desc=desc)
        except cs.ClickHouseError as exc:
            return 502, str(exc).encode()

    # ---- keyword lists (keywords.py): many terms at once against ClickHouse; stock and saved lists ----

    def ioc_dir(self) -> Optional[Path]:
        """Where this case's IOC list is kept: its state folder (the service), else the case folder."""
        return self.case_folder()

    def reports_dir(self) -> Optional[Path]:
        """Where the client report's saved copies go: the service's state folder for the case (it never writes in case
        folders), else <case>/Reports (the one-case server run by hand)."""
        from theramin_core.core.case_report.report_export import REPORTS_DIR
        return self.case_folder() / REPORTS_DIR

    def report_post(self, path: str, body: dict):
        """POST /report/pdf -> (200, PDF bytes, file name) or (status, {"error"}); /report/save -> (status, dict)."""
        from theramin_core.core.case_report import report_export as rx
        title = str(body.get("title") or "Report")[:200]
        try:
            if path == "/report/pdf":
                return 200, rx.render_pdf(body.get("html") or "", title), rx.file_stem(title) + ".pdf"
            if path == "/report/save":
                html_ = body.get("html") if body.get("pdf") else None
                return 200, rx.save(self.reports_dir(), title, body.get("markdown") or None, html_), None
        except rx.ReportError as exc:
            return 400, {"error": str(exc)}, None
        except OSError as exc:
            return 500, {"error": f"{type(exc).__name__}: {exc}"}, None
        return 404, {"error": "Not found"}, None

    def _keyword_run(self, q: dict) -> tuple[list[str], list[str], Optional[dict], str, list[str]]:
        """(terms, problems, run result or None, the list's text, filters) for /keywords and /keywords.csv."""
        from theramin_core.core import clickhouse_search as cs, keywords as kw
        text = q.get("k")
        problems: list[str] = []
        if text is None and q.get("load"):
            try:
                text = kw.load(q["load"], self.ioc_dir())
            except kw.KeywordError as exc:
                problems.append(str(exc))
        text = text or ""
        filters = [] if q.get("all") else list(kw.FILE_LISTING_FILTERS)
        if q.get("k") is None:  # loading a list shows it; running needs "Run"
            return [], problems, None, text, filters
        terms, more = kw.parse(text)
        problems += more
        if not terms:
            return [], problems + ["No terms to search for."], None, text, filters
        self.refresh()
        try:
            result = kw.run(self.ch, self.ch_cases(), terms, parse_time(q.get("from", "")), parse_time(q.get("to", "")),
                            filters=filters)
        except cs.ClickHouseError as exc:
            return terms, problems + [f"ClickHouse: {exc}"], None, text, filters
        return terms, problems, result, text, filters

    def keywords(self, q: dict) -> tuple[int, str]:
        """/keywords: run a list of terms (typed, loaded from a stock or saved list, or read from text files)."""
        from theramin_core.core import keywords as kw
        terms, problems, result, text, filters = self._keyword_run(q)
        loaded = q.get("load", "")
        ioc_dir = self.ioc_dir()
        lists = kw.lists(ioc_dir)
        opts = "".join(
            f"<optgroup label='{_e(label)}'>" + "".join(
                f"<option value='{_e(x['id'])}'{' selected' if x['id'] == loaded else ''}>{_e(x['title'])} ({x['terms']})</option>"
                for x in lists if x["scope"] == scope) + "</optgroup>"
            for label, scope in (("This case", "case"), ("Stock lists (theramin's)", "stock"), ("Saved lists (every case)", "saved"))
            if any(x["scope"] == scope for x in lists))
        current = next((x for x in lists if x["id"] == loaded), None)
        about = (f"<p class='muted'>{_e(current['description'])}</p>" if current and current["description"] else "")
        saved_name = current["name"] if current and current["scope"] == "saved" else ""
        case_loaded = bool(current and current["scope"] == "case")
        if case_loaded:
            delete = ("<button type='button' class='plain' id='kwdelete' data-case='1' "
                      "data-label=\"this case's IOC list\">Delete this case's IOC list</button>")
        elif saved_name:
            delete = (f"<button type='button' class='plain' id='kwdelete' data-name='{_e(saved_name)}' "
                      f"data-label='{_e(saved_name)}'>Delete {_e(saved_name)}</button>")
        else:
            delete = ""
        cases = self.ch_cases()
        state = {"from": q.get("from", ""), "to": q.get("to", "")}
        form = (
            f"<form action='keywords' class='kwform'><div class='row'><label>A list<select name='load'>"
            f"<option value=''>(type or upload below)</option>{opts}</select></label><button class='plain'>Load</button>"
            f"</div></form>{about}"
            f"<form action='keywords' class='kwform'><label>Terms, one per line (# starts a comment)"
            f"<textarea id='kwtext' name='k' spellcheck='false'>{_e(text)}</textarea></label>"
            f"<div class='row'><label>Add text files<input type='file' id='kwfiles' accept='.txt,text/plain' multiple></label>"
            + time_field("from", "From (UTC)", state["from"]) + time_field("to", "To (UTC)", state["to"]) +
            f"<label class='check'><input type='checkbox' name='all' value='1'{' checked' if q.get('all') else ''}>"
            f"Include file listings ($MFT, USN, key timeline, CLSID)</label>"
            + (f"<input type='hidden' name='load' value='{_e(loaded)}'>" if loaded else "") +
            f"<button>Run</button></div>"
            f"<div class='row'><label>Save as<input id='kwname' size='28' value='{_e(saved_name)}' "
            f"placeholder='my list'></label><button type='button' class='plain' id='kwsave'>Save list</button>"
            + (f"<button type='button' class='plain' id='kwsavecase'>Save as this case's IOC list</button>" if ioc_dir else "")
            + delete +
            f"</div><p id='kwmsg' class='muted'>{'Saved.' if q.get('saved') else ''}</p>"
            # the lists' versions as this page saw them: a save or delete is refused when one changed since
            f"<div id='kwversions' hidden data-v='{_e(json.dumps(kw.versions(ioc_dir)))}'></div>"
            "<div id='kwconflict' hidden><p class='warn' id='kwconflictmsg'></p><label>The saved copy"
            "<textarea id='kwcurrent' readonly></textarea></label><div class='row'>"
            "<button type='button' class='plain' id='kwmerge'>Add its terms to mine</button></div></div></form>")
        parts = [f"<h1>Keyword lists <span class='muted'>· {_e(', '.join(cases))} on ClickHouse</span></h1>",
                 "<p class='muted'>Each line is searched for as written, ignoring case, anywhere in a record: the record "
                 "search's test, so a term's count is what searching \"term\" there gives. Every term is found in one pass. "
                 "File listings are left out unless included: there a program's name only says its file is on the "
                 f"volume. Saved lists are kept in {_e(kw.user_dir())}, for every case"
                 + (f"; this case's IOC list in {_e(ioc_dir / kw.CASE_FILE)}" if ioc_dir else "") + ".</p>", form]
        parts += [f"<p class='warn'>{_e(p)}</p>" for p in problems]
        if result:
            res = result["results"]
            hit = sorted((r for r in res if r["hits"]), key=lambda r: (-r["hits"], r["term"].lower()))
            miss = [r["term"] for r in res if not r["hits"]]
            span = ""
            if state["from"] or state["to"]:
                span = f" · {_e(state['from'] or '…')} .. {_e(state['to'] or '…')} UTC"
            csv_q = urlencode([(k, v) for k, v in (("k", text), ("from", state["from"]), ("to", state["to"]),
                                                   ("all", q.get("all", ""))) if v])
            parts.append(f"<p><b>{len(hit)}</b> of {len(terms)} terms found{span} <span class='muted'>· {result['seconds']} s, "
                         f"{_e(result['matcher'])}</span> · <a href='keywords.csv?{_e(csv_q)}'>CSV</a></p>")
            rows = []
            for r in hit:
                sq = [("q", '"' + r["term"].replace('"', "") + '"')] + [("f", f) for f in filters] + \
                     [(k, v) for k, v in state.items() if v]
                hosts = ", ".join(f"{h} {n:,}" for h, n in list(r["hosts"].items())[:5]) + \
                    (f", +{len(r['hosts']) - 5} more" if len(r["hosts"]) > 5 else "")
                types = ", ".join(f"{t} {n:,}" for t, n in r["types"][:3]) + (", …" if len(r["types"]) > 3 else "")
                rows.append(f"<tr><td><a href='search?{_e(urlencode(sq))}'><code>{_e(r['term'])}</code></a></td>"
                            f"<td class='nw'>{r['hits']:,}</td><td>{_e(hosts)}</td><td>{_e(types)}</td>"
                            f"<td class='nw'>{_e(_iso(parse_time(str(r['first']))) if r['first'] else '—')}</td>"
                            f"<td class='nw'>{_e(_iso(parse_time(str(r['last']))) if r['last'] else '—')}</td></tr>")
            if rows:
                parts.append("<div class='scroll'><table><thead><tr><th>Term</th><th>Records</th><th>Hosts</th>"
                             "<th>Record types</th><th>First (UTC)</th><th>Last (UTC)</th></tr></thead><tbody>"
                             + "".join(rows) + "</tbody></table></div>")
            if miss:
                parts.append(f"<h2>Not found ({len(miss)})</h2><p class='muted'>" +
                             " · ".join(f"<code>{_e(t)}</code>" for t in miss) + "</p>")
        return 200, self.page("Keyword lists", "".join(parts)).replace("</body>", KEYWORDS_SCRIPT + "</body>", 1)

    def keywords_csv(self, q: dict) -> tuple[int, bytes]:
        import csv
        import io
        terms, problems, result, _, _ = self._keyword_run(q)
        if not result:
            return 400, ("\n".join(problems) or "Nothing run").encode()
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["term", "records", "hosts", "record_types", "first_utc", "last_utc"])
        for r in result["results"]:
            w.writerow([r["term"], r["hits"], "; ".join(f"{h} {n}" for h, n in r["hosts"].items()),
                        "; ".join(f"{t} {n}" for t, n in r["types"]),
                        _iso(parse_time(str(r["first"]))) if r["first"] else "", _iso(parse_time(str(r["last"]))) if r["last"] else ""])
        return 200, out.getvalue().encode("utf-8")

    def keywords_post(self, path: str, body: dict) -> tuple[int, dict]:
        from theramin_core.core import keywords as kw
        try:
            if body.get("case"):
                ioc_dir = self.ioc_dir()
                if ioc_dir is None:
                    return 400, {"error": "Open a case to keep an IOC list for it"}
                if path == "/keywords/save":
                    return 200, kw.save_case(ioc_dir, body.get("text", ""), _version(body))
                if path == "/keywords/delete":
                    kw.delete_case(ioc_dir, _version(body))
                    return 200, {"deleted": kw.CASE_ID}
            if path == "/keywords/save":
                return 200, kw.save(str(body.get("name", "")), body.get("text", ""), _version(body))
            if path == "/keywords/delete":
                kw.delete(str(body.get("name", "")), _version(body))
                return 200, {"deleted": body.get("name")}
        except kw.KeywordConflict as exc:
            return 409, {"error": str(exc), "conflict": {"current": exc.current, "version": exc.version,
                                                         "changed": exc.changed}}
        except kw.KeywordError as exc:
            return 400, {"error": str(exc)}
        except OSError as exc:
            return 500, {"error": f"{type(exc).__name__}: {exc}"}
        return 404, {"error": "Not found"}

    # ---- saved queries (case_mcp.py's saved_query tool): every query of reference/queries and the user's ----

    _QUERY_LABELS = {"host": "Host", "start": "From (UTC)", "end": "To (UTC)", "text": "Text", "user": "User",
                     "channel": "Channel", "event_id": "Event ID"}

    def _query_case(self):
        """case_mcp's Case over these paths (made once; folders read again on each use), as the Ask panel's, but with
        room for a page of rows rather than a model's context."""
        from theramin_core.core import case_mcp as cm
        if getattr(self, "_qcase", None) is None:
            self._qcase = cm.Case(self.paths, log=None, max_text=20_000_000, query_dirs=self.query_dirs)
        self._qcase.refresh()
        return self._qcase

    def _run_saved(self, q: dict) -> tuple[Optional[dict], Optional[str]]:
        """(the saved_query tool's result, an error) for ?name=...&<params>&limit=."""
        from theramin_core.core import case_mcp as cm
        case = self._query_case()
        query = case.saved.get(q.get("name", ""))
        if query is None:
            return None, f"no saved query named {q.get('name', '')!r}"
        args = {"name": query["name"], "limit": q.get("limit") or 500}
        args.update({k: q[k] for k in query["params"] if q.get(k)})
        result, is_error = cm.call_tool(case, "saved_query", args)
        return (None, result.get("error")) if is_error else (result, None)

    @staticmethod
    def _query_cell(column: str, value: Any) -> str:
        if value is None or value == "":
            return "<span class='muted'>—</span>"
        if (column == "doc_id" or column.endswith("_doc_id")) and isinstance(value, str):
            return (f"<a class='reclink' data-title='{_e(value)}' href='{_e('record?' + urlencode({'doc_id': value}))}'>"
                    f"<code>{_e(value[:12])}</code></a>")
        if column == "notes" and isinstance(value, list) and all(isinstance(x, str) for x in value):
            # a query's notes (srum_programs): one tag each, each on one line
            return "".join(f"<span class='chip nw'>{_e(x)}</span>" for x in value) or "<span class='muted'>—</span>"
        if isinstance(value, list) and all(not isinstance(x, (dict, list)) for x in value):
            value = ", ".join("" if x is None else str(x) for x in value)  # logs, fields, event IDs: as words
        if isinstance(value, (dict, list)):
            return f"<code class='val'>{_e(json.dumps(value, ensure_ascii=False, default=str))}</code>"
        text = str(value)
        # short values (a host, a scope, a time, a number) stay on one line; long ones wrap
        # (a SID is 46 characters: one line)
        return f"<span class='nw'>{_e(text)}</span>" if len(text) <= 48 and " " not in text else _e(text)

    @staticmethod
    def _sort_value(value: Any) -> str:
        """A number's data-n attribute, so the results' sort (RESIZE_JS) orders it as a number (1.5 before 10, -2
        before 1); other values sort by their text."""
        from decimal import Decimal
        if isinstance(value, (int, float, Decimal)) and not isinstance(value, bool) and value == value:
            return f" data-n='{value}'"
        return ""

    def queries(self, q: dict) -> tuple[int, str]:
        """/queries: the saved queries; ?name= one of them, its parameters' form and its rows."""
        case = self._query_case()
        name = q.get("name", "")
        query = case.saved.get(name)
        if q.get("alltime") and query is not None:  # "Run for all time": the form's From/To are dropped
            q = {k: v for k, v in q.items() if k not in ("start", "end", "alltime")} | {"run": "1"}
        parts = ["<h1>Saved queries</h1><p class='muted'>SQL written for theramin's records and checked against real ones -- the "
                 "queries the Ask panel uses, run here directly on the case's DuckDB files (no ClickHouse needed). Your own "
                 ".sql files in ~/.config/theramin/queries are listed too.</p>"]
        parts += [f"<p class='warn'>{_e(p)}</p>" for p in case.query_problems]
        if query is None:
            if name:
                parts.append(f"<p class='warn'>No saved query named {_e(name)}.</p>")
            def run_cell(n: str, x: dict) -> str:
                needs = [self._QUERY_LABELS.get(k, k) for k, r in x["params"].items() if r]
                if needs:  # a required parameter: only the form can run it
                    return f"<span class='muted'>needs {_e(', '.join(needs))}</span>"
                return f"<a class='nw' href='{_e('queries?' + urlencode({'name': n, 'run': '1'}))}'>Run, all time</a>"
            rows = "".join(
                f"<tr><td><a href='{_e('queries?' + urlencode({'name': n}))}'><b>{_e(n)}</b></a></td>"
                f"<td>{_e(x['description'])}</td><td class='nw'>{_e(', '.join(k + (' *' if r else '') for k, r in x['params'].items()) or '—')}</td>"
                f"<td>{run_cell(n, x)}</td></tr>"
                for n, x in sorted(case.saved.items()))
            parts.append("<div class='scroll'><table><thead><tr><th>Query</th><th>What it returns</th><th>Parameters</th><th>Run</th></tr></thead>"
                         f"<tbody>{rows}</tbody></table></div><p class='muted'>* required. \"Run, all time\" runs a query with "
                         "every parameter empty: every host, no From/To, at most 500 rows.</p>")
            return 200, self.page("Saved queries", "".join(parts))
        fields = []
        for k, required in query["params"].items():
            label = self._QUERY_LABELS.get(k, k) + (" *" if required else "")
            v = q.get(k, "")
            if k == "host":
                opts = "<option value=''>(every host)</option>" + "".join(
                    f"<option{' selected' if h == v else ''}>{_e(h)}</option>" for h in case.hosts)
                fields.append(f"<label>{_e(label)}<select name='host'>{opts}</select></label>")
            elif k in ("start", "end"):    # the same date and time picker as the record search and the summary
                fields.append(time_field(k, _e(label), v, required))
            else:
                ph = {"channel": "Security", "event_id": "4624"}.get(k, "")
                fields.append(f"<label>{_e(label)}<input name='{_e(k)}' size='{22 if k in ('start', 'end') else 18}' "
                              f"value='{_e(v)}' placeholder='{_e(ph)}'{' required' if required else ''}></label>")
        limit = q.get("limit", "500")
        fields.append(f"<label>Rows (at most 1,000)<input name='limit' type='number' min='1' max='1000' value='{_e(limit)}'></label>")
        parts.append(f"<p><a href='queries'>‹ every saved query</a></p><h2>{_e(name)}</h2><p>{_e(query['description'])}</p>"
                     f"<form action='queries'><input type='hidden' name='name' value='{_e(name)}'>"
                     f"<input type='hidden' name='run' value='1'>{''.join(fields)}<button>Run</button>"
                     + ("<button name='alltime' value='1' title='Run with From and To empty: every record, "
                        "whatever its time'>Run for all time</button>" if {"start", "end"} & set(query["params"]) else "")
                     + "</form>")
        if not q.get("run"):  # opening a query shows its form; Run runs it (some take seconds on a large case)
            return 200, self.page(f"Saved query: {name}", "".join(parts))
        result, error = self._run_saved(q)
        if error:
            parts.append(f"<p class='warn'>{_e(error)}</p>")
            return 200, self.page(f"Saved query: {name}", "".join(parts))
        outs = result.get("databases") or [result]
        csv_q = urlencode([(k, v) for k, v in q.items() if v and k != "run"])
        total = sum(o.get("row_count", 0) for o in outs)
        if {"start", "end"} & set(query["params"]):
            span = (f"from {q['start']}" if q.get("start") else "") + (" " if q.get("start") and q.get("end") else "") + \
                   (f"to {q['end']}" if q.get("end") else "")
            parts.append(f"<p class='muted'>Time: {_e(span) if span else 'all time (no From or To)'}</p>")
        parts.append(f"<p><b>{total:,}</b> rows" + (f" · <a href='queries.csv?{_e(csv_q)}'>CSV</a>" if total else "") +
                     "".join(f" <span class='warn'>· {_e(o['database'])}: more rows than shown (raise Rows, or narrow it; "
                             "sorting a column sorts the rows shown)</span>"
                             for o in outs if o.get("truncated")) + "</p>")
        if result.get("note"):
            parts.append(f"<p class='muted'>{_e(result['note'])}</p>")
        if result.get("ignored_arguments"):
            parts.append(f"<p class='muted'>Ignored: {_e(result['ignored_arguments'])}</p>")
        for o in outs:
            if not o.get("rows"):
                continue
            if len(outs) > 1:
                parts.append(f"<h3>{_e(o['database'])}</h3>")
            cols = o["columns"]
            head = "".join(f"<th>{_e(c)}</th>" for c in cols)
            body = "".join("<tr>" + "".join(
                f"<td{self._sort_value(v)}>{self._query_cell(c, v)}</td>" for c, v in zip(cols, row)) + "</tr>"
                for row in o["rows"])
            parts.append(f"<div class='scroll'><table class='resizable' data-key='{_e(name)}'><thead><tr>{head}</tr></thead>"
                         f"<tbody>{body}</tbody></table></div>")
        if "class='resizable'" in "".join(parts):
            parts.append(RESIZE_SCRIPT)
        return 200, self.page(f"Saved query: {name}", "".join(parts))

    def queries_csv(self, q: dict) -> tuple[int, bytes]:
        import csv
        import io
        result, error = self._run_saved(q)
        if error:
            return 400, error.encode()
        out = io.StringIO()
        w = csv.writer(out)
        for i, o in enumerate(result.get("databases") or [result]):
            if i == 0:
                w.writerow(o["columns"])
            for row in o["rows"]:
                w.writerow([json.dumps(v, ensure_ascii=False, default=str) if isinstance(v, (dict, list)) else
                            ("" if v is None else v) for v in row])
        return 200, out.getvalue().encode("utf-8")

    def pivot(self, page: str, q: dict) -> tuple[int, str]:
        host = q.get("host", "")
        if duckdb is None:
            return 500, self.page("Case query", f"<p class='warn'>duckdb is not installed in {_e(sys.executable)}.</p>")
        if host not in self.hosts:
            self.refresh()  # a host processed since this started
        if host not in self.hosts:
            return 404, self.page("Case query", f"<p class='warn'>No host {_e(host)!r} in {_e(', '.join(map(str, self.dbs)))}.</p>")
        db = self.hosts[host]
        values: dict[str, Any] = {"host": host, "fallback": db.parent.name}
        if page in ("time", "records"):
            t = parse_time(q.get("t", ""))
            try:
                w = max(0.0, min(1440.0, float(q.get("w") or DEFAULT_WINDOW)))
            except ValueError:
                w = DEFAULT_WINDOW
            if t is None:
                return 400, self.page("Case query", f"<p class='warn'>Not a time: {_e(q.get('t'))!r}.</p>")
            start, end = t - timedelta(minutes=w), t + timedelta(minutes=w)
            values.update(start=start.isoformat(sep=" "), end=end.isoformat(sep=" "))
            w_text = f"{w:g}"
            title = f"{host} · {_iso(t)} ± {w_text} min"
            form = (f"<form action='{page}'><input type='hidden' name='host' value='{_e(host)}'>" + time_field("t", "Time (UTC)", _iso(t), True)
                    + f"<label>Minutes either side<input name='w' type='number' min='0' max='1440' "
                    f"value='{_e(w_text)}'></label><button>Search</button>"
                    + (f"<a href='records?{_e(urlencode({'host': host, 't': _iso(t), 'w': w_text}))}'>Every record</a>" if page == "time" else
                       f"<a href='time?{_e(urlencode({'host': host, 't': _iso(t), 'w': w_text}))}'>Alerts &amp; EVTX</a>") + "</form>")
        else:
            raw = q.get("path", "")
            key = file_key(raw)
            if not key:
                return 400, self.page("Case query", "<p class='warn'>No path.</p>")
            values.update(path=key, name=key.rsplit("\\", 1)[-1])
            title = f"{host} · {key}"
            parent = key.rsplit("\\", 1)[0] if "\\" in key else ""
            form = (f"<form action='file'><input type='hidden' name='host' value='{_e(host)}'><label>Path<input name='path' size='60' "
                    f"value='{_e(raw)}'></label><button>Search</button>"
                    f"<a href='{_e('fs?' + urlencode({'host': host, 'path': parent}))}'>The folder it is in</a></form>")
        parts = [f"<h1>{_e(title)}</h1><p class='muted'>{_e(db)}</p>", form]
        for kind in PAGES[page]:
            try:
                columns, rows, more = run_pivot(db, kind, values)
            except Exception as exc:  # noqa: BLE001 -- shown on the page
                parts.append(f"<h2>{_e(PIVOT_SQL[kind]['label'])}</h2><p class='warn'>{_e(type(exc).__name__)}: {_e(exc)}</p>")
                continue
            count = (f"first {ROW_LIMIT:,} rows (more not shown: narrow the window)" if more
                     else f"{len(rows):,} row{'' if len(rows) == 1 else 's'}")
            parts.append(f"<h2>{_e(PIVOT_SQL[kind]['label'])} <span class='muted'>· {count}</span></h2>")
            parts.append(_table(columns, rows, host) if rows else "<p class='muted'>None.</p>")
        return 200, self.page(title, "".join(parts))

    # ---- /fs: the File system page, a folder listing of a host's $MFT (mft_browse.py) ----

    def fs(self, q: dict) -> tuple[int, str]:
        """/fs: a host's folders and files from its $MFT. rows=1: only the <tr> rows of one folder (the tree's ▸ loads
        a folder's rows into the page under it, depth= deep), with the page's sort and deleted/flag filters."""
        from . import mft_browse as mb
        fragment = q.get("rows") == "1"
        if duckdb is None:
            return 500, self.page("Browse filesystem", f"<p class='warn'>duckdb is not installed in {_e(sys.executable)}.</p>")
        host = q.get("host") or next(iter(self.hosts), "")
        if host not in self.hosts:
            self.refresh()
        if host not in self.hosts:
            return 404, ("" if fragment else self.page("Browse filesystem", f"<p class='warn'>No host {_e(host)!r} in this case.</p>"))
        db = self.hosts[host]
        folder = mb.folder_key(q.get("path", ""))
        below, noname = (q.get("below") == "1", q.get("noname") == "1") if not fragment else (False, False)
        text, sort = ("" if fragment else q.get("q", "").strip()), q.get("sort", "name")
        hide, flagged = q.get("hide") == "1", q.get("flag") == "1"
        sort = sort if sort in mb.SORTS else "name"
        try:
            depth = max(0, min(64, int(q.get("depth") or 0)))
        except ValueError:
            depth = 0
        con = duckdb.connect(str(db), read_only=True)
        try:
            limit_duckdb(con)
            vols = mb.volumes(con, host, db.parent.name)
            vol_names = [v for v, _ in vols]
            vol = q.get("vol", "")
            vol = vol if vol in vol_names else (vol_names[0] if vol_names else "")
            res = mb.listing(con, host, db.parent.name, vol, folder, below, text, hide, flagged, sort, noname) if vols else None
        except Exception as exc:  # noqa: BLE001 -- shown on the page
            return 500, ("" if fragment else self.page("Browse filesystem", f"<p class='warn'>{_e(type(exc).__name__)}: {_e(exc)}</p>"))
        finally:
            con.close()
        drive = vol or "C:"
        state = {"host": host, "vol": vol, "q": text, "sort": sort if sort != "name" else "", "hide": "1" if hide else "",
                 "flag": "1" if flagged else ""}

        def link(**kw) -> str:
            v = {**state, "path": folder, "below": "1" if below else "", **kw}
            return "fs?" + urlencode({k: x for k, x in v.items() if x})

        if fragment:
            if res is None:
                return 404, ""
            return 200, "".join(self._fs_rows(res, host, vol, folder, depth, link, tree=True))

        hosts = "".join(f'<option{" selected" if h == host else ""}>{_e(h)}</option>' for h in self.hosts)
        vsel = ("<label>Volume<select name='vol'>" + "".join(
            f"<option value='{_e(v)}'{' selected' if v == vol else ''}>{_e(v or 'C: (Windows)')} · {n:,}</option>"
            for v, n in vols) + "</select></label>") if len(vols) > 1 else f"<input type='hidden' name='vol' value='{_e(vol)}'>"
        sorts = {"name": "Name", "size": "Size", "si_created": "Created ($SI)", "si_modified": "Modified ($SI)",
                 "si_changed": "MFT changed ($SI)", "fn_created": "Created ($FN)"}
        form = (f"<form action='fs'><label>Host<select name='host'>{hosts}</select></label>{vsel}"
                f"<label>Folder<input name='path' size='44' value='{_e(drive + chr(92) + folder.replace('/', chr(92)))}'></label>"
                f"<label>Names containing<input name='q' size='18' value='{_e(text)}'></label>"
                "<label>Sort<select name='sort'>" + "".join(
                    f"<option value='{k}'{' selected' if k == sort else ''}>{v}</option>" for k, v in sorts.items()) + "</select></label>"
                f"<label class='check'><input type='checkbox' name='below' value='1'{' checked' if below else ''}> This folder and below</label>"
                f"<label class='check'><input type='checkbox' name='hide' value='1'{' checked' if hide else ''}> Hide deleted</label>"
                f"<label class='check'><input type='checkbox' name='flag' value='1'{' checked' if flagged else ''}> Only $SI before $FN</label>"
                "<button>List</button></form>")
        title = f"{host} · {drive}\\{folder.replace('/', chr(92))}" + (" · entries with no name" if noname else "")
        if not vols:
            return 200, self.page(title, f"<h1>Browse filesystem</h1>{form}<p class='muted'>No $MFT records for {_e(host)} "
                                         "(the $MFT wasn't collected, or mft_parse wasn't selected).</p>")
        crumbs = [f"<a href='{_e(link(path='', noname=''))}'>{_e(drive)}</a>"]
        acc: list[str] = []
        for part in folder.split("/") if folder else []:
            acc.append(part)
            crumbs.append(f"<a href='{_e(link(path='/'.join(acc)))}'>{_e(part)}</a>")
        if noname:
            crumbs.append("<span>entries with no name</span>")
        entries = res["entries"]
        n_del = sum(1 for e in entries if e["deleted"])
        n_flag = sum(1 for e in entries if e["si_before_fn"])
        shown = (f"first {len(entries):,} (more not shown: filter by name, or open a subfolder)" if res["more"]
                 else f"{len(entries):,}")
        head = (f"<p class='muted'>{shown} entr{'y' if len(entries) == 1 else 'ies'}"
                + (" in this folder and below" if below else "") + (f" · {n_del:,} deleted" if n_del else "")
                + (f" · {n_flag:,} with $SI created before $FN created" if n_flag and flagged else "")
                + (f" · {len(res['implied']):,} folder(s) with no entry of their own" if res["implied"] else "") + "</p>")
        other = (f"<a href='{_e(link(below='' if below else '1'))}'>"
                 + ("This folder only" if below else "This folder and below") + "</a>") if not noname else ""
        unnamed = (f"<p class='muted'>{res['noname']:,} entries have no readable name (the parser names each [UNKNOWN]): "
                   f"<a href='{_e(link(path='', below='', noname='1'))}'>list them</a></p>") if res["noname"] else ""
        rows = self._fs_rows(res, host, vol, folder, 0, link, tree=not below and not noname, noname=noname, below=below)
        table = ("<div class='scroll'><table class='fs'><thead><tr><th></th><th>Name</th><th>Size</th><th>Created ($SI)</th>"
                 "<th>Modified ($SI)</th><th>Accessed ($SI)</th><th>MFT changed ($SI)</th><th>Created ($FN)</th>"
                 "<th>Entry-seq</th><th></th></tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
                 if rows else "<p class='muted'>Nothing here" + (" matching the filter." if text or hide or flagged else ".") + "</p>")
        note = ("<p class='muted'>From the host's parsed $MFT (deleted entries included, as long as their record wasn't "
                "reused). ▸ opens a folder in place, under its row; its name opens it as its own page. A file's name opens "
                "its $MFT entries and USN history; {} opens the whole record; a time opens the alerts and event-log events "
                "around it. Only $SI before $FN: entries whose $STANDARD_INFORMATION created time is earlier than their "
                "$FILE_NAME created time, as when a file's times are set after it was made -- by timestomping, but far more "
                "often by installers, archives and copies (over half the files of a stock system): use it to narrow a "
                "folder you already suspect.</p>")
        return 200, self.page(title, f"<h1>Browse filesystem <span class='muted'>· {_e(host)}</span></h1>{form}"
                                     f"<p>{' / '.join(crumbs)}{' <span class=\'muted\'>·</span> ' + other if other else ''}</p>"
                                     f"{head}{unnamed}{table}{note}{FS_SCRIPT}")

    @staticmethod
    def _fs_rows(res: dict, host: str, vol: str, folder: str, depth: int, link, tree: bool, noname: bool = False,
                 below: bool = False) -> list[str]:
        """The File system table's rows for one listing: folders with no entry first, then the entries. tree: each
        folder gets a ▸ that loads its rows under it (depth + 1, indented)."""
        subs = res["subfolders"]
        pad = f" style='padding-left:calc(9px + {depth * 1.4:g}em)'" if depth else ""
        sys_vol = vol == ""

        def t(v) -> str:
            if v is None:
                return "<td class='muted'>—</td>"
            iso = _iso(v)
            return (f"<td class='nw'><a href='{_e('time?' + urlencode({'host': host, 't': iso, 'w': 1}))}' "
                    f"title='Alerts and EVTX events within a minute'>{_e(iso[:19].replace('T', ' '))}</a></td>")

        def toggle(path: str) -> str:
            if not tree:
                return ""
            src = link(path=path, below="", rows="1", depth=str(depth + 1))
            return (f"<button type='button' class='fstoggle' aria-expanded='false' data-src='{_e(src)}' "
                    "title='Show what is in this folder, here'>▸</button>")

        rows = []
        for name in res["implied"]:
            path = f"{folder}/{name}" if folder else name
            rows.append(f"<tr data-depth='{depth}'><td></td><td class='name'{pad}>{toggle(path)}"
                        f"<a href='{_e(link(path=path, below=''))}'><b>{_e(name)}/</b></a></td>"
                        f"<td class='nw'>{subs[name.lower()][1]:,} below</td><td colspan='7' class='muted'>no entry of its own: "
                        "the folder's entry was deleted and reused, or its name changed</td></tr>")
        for e in res["entries"]:
            name, full = e["name"], e["path"]
            marks = (["<span class='warn'>deleted</span>"] if e["deleted"] else []) + \
                    ([f"<span title='alternate data streams'>{e['ads']} ADS</span>"] if e["ads"] else [])
            if e["is_dir"] and not noname:
                sub = subs.get(name.lower()) if not below else None
                cell = (toggle(full) if sub else ("<span class='fsnone'></span>" if tree else "")) + \
                    f"<a href='{_e(link(path=full, below=''))}'><b>{_e(name)}/</b></a>"
                size = f"{sub[1]:,} below" if sub else ("empty" if not below else "")
            else:
                pivot = ("file?" + urlencode({"host": host, "path": full})) if sys_vol and not noname else None
                cell = ("<span class='fsnone'></span>" if tree else "") + \
                    (f"<a href='{_e(pivot)}' title='$MFT entries and USN history of this path'>{_e(name)}</a>" if pivot else _e(name))
                size = f"{e['size']:,}" if e["size"] is not None else ""
            rec = (f"<a class='reclink' data-title='{_e(full)}' href='{_e('record?' + urlencode({'doc_id': e['doc_id']}))}' "
                   "title='The whole $MFT record'>{}</a>") if e["doc_id"] else ""
            rows.append(f"<tr data-depth='{depth}'><td class='nw'>{rec}</td><td class='name'{pad}>{cell}</td><td class='nw'>{size}</td>"
                        f"{t(e['si_created'])}{t(e['si_modified'])}{t(e['si_accessed'])}{t(e['si_changed'])}{t(e['fn_created'])}"
                        f"<td class='nw'>{e['entry'] if e['entry'] is not None else ''}-{e['sequence'] if e['sequence'] is not None else ''}</td>"
                        f"<td class='nw'>{' '.join(marks)}</td></tr>")
        if depth and res["more"]:
            rows.append(f"<tr data-depth='{depth}'><td></td><td class='name muted' colspan='9'{pad}>first "
                        f"{len(res['entries']):,} shown: <a href='{_e(link(path=folder, below=''))}'>open the folder</a> "
                        "to filter it</td></tr>")
        return rows

def _version(body: dict) -> Optional[str]:
    """The version a save or delete was sent with (the page always sends one; None: no check, an older page)."""
    v = body.get("version")
    return v if isinstance(v, str) and (v == "none" or re.fullmatch(r"[0-9a-f]{64}", v)) else None


def _ask_log_name() -> str:
    """The Ask log's file name. With the state shared by several case servers (THERAMIN_SHARED_STATE), one file per
    server (<name>-<host>.jsonl): two servers never append to one file over SMB."""
    name = _mcp().LOG_NAME
    from theramin_core.core.resources import shared_state
    if shared_state() is None:
        return name
    host = re.sub(r"[^A-Za-z0-9._-]", "_", socket.gethostname()) or "host"
    stem, dot, ext = name.rpartition(".")
    return f"{stem}-{host}.{ext}" if dot else f"{name}-{host}"


def default_asker(paths: list[Path], query_dirs: list, steps: Optional[int] = None, log: Optional[Path] = None,
                  name: Optional[str] = None) -> tuple[Any, Any, str]:
    """(asker, profile, note): the LLM configuration's profile `name` (default: its default) answering for these
    paths, or (None, None, why not)."""
    from theramin_core.core import case_ask, llm_config
    llm_config.apply_keys()
    cfg = llm_config.load()
    if not (name or cfg.default):
        return None, None, NO_SHARED_LLM
    try:
        profile = cfg.get(name or None)
        asker = case_ask.Asker(paths, profile.build(), max_steps=max(1, steps or profile.steps), query_dirs=query_dirs, log=log)
    except (llm_config.LLMConfigError, case_ask.AskError) as exc:
        return None, None, f"The LLM profile didn't start: {exc}"
    return asker, profile, ""


class CaseRoot(App):
    """--cases-root's own pages: the list of cases and a search across all of them (every case's DuckDB file's rows
    in ClickHouse); each row links into its case's pages."""

    def __init__(self, cases: "Cases"):
        self.cases = cases
        super().__init__([cases.root], ch=cases.ch)

    def refresh(self) -> None:
        self.dbs = [db for folder in self.cases.folders().values() for db in find_databases([folder])]
        self.summaries, self.hosts, self.problems = [], {}, []

    def ioc_dir(self) -> Optional[Path]:
        return None  # IOC lists belong to a case: open it

    def reports_dir(self) -> Optional[Path]:
        return None  # reports belong to a case

    def case_link(self, case: str) -> Optional[str]:
        folder = self.cases.folder_of(case)
        return f"cases/{quote(folder)}/" if folder else None

    def nav(self) -> str:
        return '<a href="./">Cases</a>' + (' <span class="muted">·</span> <a href="search">Search every case</a>'
                                           ' <span class="muted">·</span> <a href="keywords">Keyword lists</a>' if self.ch else "")

    def index(self) -> str:
        rows = []
        for name, folder in self.cases.folders().items():
            dbs = find_databases([folder])
            where = "" if folder.parent == self.cases.root else f"<div class='muted'>{_e(folder)}</div>"
            summary = folder / SUMMARY
            when = max((d.stat().st_mtime for d in dbs), default=0)
            rows.append(f"<tr><td><a href='cases/{_e(quote(name))}/'><b>{_e(name)}</b></a>{where}</td>"
                        f"<td>{len(dbs)}</td><td class='nw'>{_e(time.strftime('%Y-%m-%d %H:%M', time.gmtime(when))) if when else '—'}</td>"
                        f"<td>{'<a href=' + chr(39) + 'cases/' + _e(quote(name)) + '/' + chr(39) + '>case summary</a>' if summary.is_file() else '<span class=muted>none yet</span>'}</td></tr>")
        search = ("<h2>Search every case</h2><form action='search'><label>Text (every word; \"exact text\"; -exclude; a OR b; ( ))"
                  "<input name='q' size='60' autofocus></label><button>Search</button></form>" if self.ch else
                  "<p class='muted'>No search across cases: ClickHouse doesn't answer (theramin's post-processing loads it).</p>")
        return self.page("Cases", (
            f"<h1>Cases</h1><p class='muted'>Every case folder under {_e(self.cases.root)} with a DuckDB file, and every case "
            "folder elsewhere that theramin processed (its path under the name), read again on each visit: a case processed "
            "since the server started is here. A folder this server can't read isn't listed (theramin's option 5 names "
            "them).</p>" + search +
            "<h2>Cases</h2><div class='scroll'><table><thead><tr><th>Case</th><th>DuckDB files</th><th>Last processed (UTC)</th>"
            "<th>Summary</th></tr></thead><tbody>" + ("".join(rows) or "<tr><td colspan=4 class=muted>No cases yet.</td></tr>")
            + "</tbody></table></div>"))


class Cases:
    """--cases-root: every folder under root with a DuckDB file in it or its host folders is a case, served at
    /cases/<folder>/ by its own App (made the first time it is asked for; folders are read again on each request,
    so cases added later appear). With --case-registry (theramin's /var/lib/theramin/cases.tsv: name, folder, first
    used), every case folder listed there is one too, wherever it is: /cases/<its folder's name>/, or <name>~2, ~3
    ... when another case has that name. The list and the search across cases: CaseRoot at /."""

    def __init__(self, root: Path, ch: Any = None, query_dirs: Optional[list] = None,
                 state_root: Optional[Path] = None, llm_profile: Optional[str] = None, llm: bool = True,
                 registry: Optional[Path] = None):
        self.registry = registry
        self.root, self.ch, self.query_dirs = root.resolve(), ch, query_dirs or []
        self.state_root = state_root
        self.llm_profile, self.llm = llm_profile, llm
        self.apps: dict[str, App] = {}
        self.lock = threading.Lock()
        self.root_app = CaseRoot(self)

    def folders(self) -> dict[str, Path]:
        """{name in the URL: case folder}: the root's folders with a DuckDB file (sorted), then the registry's
        (in its order) that exist, are readable and have one, and aren't one of those."""
        out: dict[str, Path] = {}
        try:
            dirs = sorted(d for d in self.root.iterdir() if d.is_dir() and not d.name.startswith("."))
        except OSError:
            dirs = []
        for d in dirs:
            if find_databases([d]):
                out[d.name] = d.resolve()
        seen = set(out.values())
        for folder in self._registered():
            if folder in seen or folder == self.root or not folder.is_dir() or not find_databases([folder]):
                continue
            seen.add(folder)
            name, n = folder.name, 1
            while name in out:
                n += 1
                name = f"{folder.name}~{n}"
            out[name] = folder
        return out

    def _registered(self) -> list[Path]:
        if not self.registry:
            return []
        try:
            lines = self.registry.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        out = []
        for line in lines:
            parts = line.split("\t")
            if len(parts) >= 2 and parts[1].startswith("/"):
                try:
                    out.append(Path(parts[1]).resolve())
                except (OSError, RuntimeError):
                    continue
        return out

    def names(self) -> list[str]:
        return list(self.folders())

    def folder_of(self, case: str) -> Optional[str]:
        """The case (its name here) a ClickHouse Case (a DuckDB file's name) is in."""
        for name, folder in self.folders().items():
            if any(clickhouse_case(db) == case for db in find_databases([folder])):
                return name
        return None

    def get(self, name: str) -> Optional[App]:
        """The App for case folder `name` -- an immediate folder of root, never a path out of it."""
        if not name or name in (".", "..") or "/" in name or "\x00" in name:
            return None
        folder = self.folders().get(name)  # only a listed case: never a path made from the name
        if folder is None:
            return None
        with self.lock:
            app = self.apps.get(name)
            if app is None:
                state = self.state_root / name if self.state_root else None
                asker, profile, note = (default_asker([folder], self.query_dirs, log=(state / _ask_log_name()) if state else None,
                                                      name=self.llm_profile) if self.llm else (None, None, ""))
                app = App([folder], asker, self.ch, profile, self.query_dirs, note, state_dir=state,
                          home="../" * 2)
                app.case_set = self
                app.follows_config, app.llm_name = self.llm, self.llm_profile
                self.apps[name] = app
        return app

    def resolve(self, path: str) -> tuple[Optional[App], str, Optional[str]]:
        """(app, its path, redirect): /, /search and /reference/ are the list's; /cases/<name>/... the case's."""
        if path in ("/", "/search", "/search.csv", "/keywords", "/keywords.csv", "/reference") or \
                path.startswith(("/reference/", "/keywords/")):
            return self.root_app, path, None
        if path in ("/cases", "/cases/"):
            return None, path, "/"
        if path.startswith("/cases/"):
            name, sep, rest = path[len("/cases/"):].partition("/")
            name = unquote(name)
            app = self.get(name)
            if app is None:
                return None, path, None
            if not sep:  # /cases/X -> /cases/X/, so the pages' relative links stay inside the case
                return None, path, f"/cases/{quote(name)}/"
            return app, "/" + rest, None
        return None, path, None


def clickhouse_case(db: Path) -> str:
    from theramin_core.core import clickhouse_search as cs
    return cs.case_name(db)


def resolve(app: Any, path: str) -> tuple[Optional[App], str, Optional[str]]:
    """The App a request is for: the one App of a single case, or Cases' choice."""
    return app.resolve(path) if isinstance(app, Cases) else (app, path, None)


def token_file(path: Path) -> str:
    """The login token kept in path (a permanent server's link stays the same), made the first time (mode 0600)."""
    try:
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    except FileNotFoundError:
        pass
    token = secrets.token_urlsafe(24)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(token + "\n")
    return token


# The summary is one page of inline script and styles, its data rendered as text; it fetches only from this server
# (the Ask panel and the records it cites).
# The server's own pages: no script but the theme's (by its hash), the favicon a data: image.
_SECRET_NOTE = ("<p class='warn'>Credential material (the SAM or SECURITY hive, NTDS.dit, secretsdump's output): not "
                "served unless th_case_query.py is started with --secret-files.</p>")
# A downloaded file is never a page: an .html or .svg from the evidence must not run in this server's origin
_DOWNLOAD_CSP = "sandbox; default-src 'none'"
_DOWNLOAD_CHUNK = 2**20


def is_png(path: Path) -> bool:
    """A .png whose first bytes are PNG's signature."""
    if path.suffix.lower() != ".png":
        return False
    try:
        with open(path, "rb") as f:
            return f.read(8) == b"\x89PNG\r\n\x1a\n"
    except OSError:
        return False

_PAGE_CSP = (f"default-src 'none'; style-src 'unsafe-inline'; script-src {brand.THEME_SCRIPT_SOURCE} {RECORD_SCRIPT_SOURCE} "
             f"{KEYWORDS_SCRIPT_SOURCE} {FS_SCRIPT_SOURCE} {RESIZE_SCRIPT_SOURCE}; "
             "img-src 'self' data:; connect-src 'self'; form-action 'self'")
_SUMMARY_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; form-action 'none'")
# The dfir-scripts reference's pages: their own inline script and styles, and the JSON beside them. Nothing from
# elsewhere (their Google Fonts link is refused: the pages fall back to system fonts, as offline).
_REFERENCE_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; "
                  "connect-src 'self'; form-action 'none'; base-uri 'none'")
ASK_ERRORS = (ValueError,)  # case_ask.AskError
_ASK_TURN = re.compile(r"^/ask/([0-9a-f]{16})/(\d+)$")


def _jsonl():
    """jsonl_browse.py (the /jsonl page)."""
    try:
        from theramin_core.core import jsonl_browse
    except ImportError:  # installed in /opt/venv/bin
        import th_jsonl_browse as jsonl_browse
    return jsonl_browse


def _artifact_copy():
    """artifact_copy.py (the evidence zips' names)."""
    try:
        from theramin_core.core import artifact_copy
    except ImportError:  # installed in /opt/venv/bin
        import th_artifact_copy as artifact_copy
    return artifact_copy


def _mcp():
    """case_mcp.py (imported here, not at the top: it imports this file)."""
    try:
        from theramin_core.core import case_mcp
    except ImportError:  # installed in /opt/venv/bin
        import th_case_mcp as case_mcp
    return case_mcp


# a case server user's name, as theramin users allows it
USER_NAME = re.compile(r"[A-Za-z0-9._-]{1,32}")


def make_handler(app: App, port: int, names: set[str] = frozenset({"127.0.0.1", "localhost"}), token: Optional[str] = None,
                 proxied: bool = False):
    """names: host names and addresses requests may be addressed to; "name:port" for a forwarded port.
    token: every request needs it (?token= once, then the cookie; or Authorization: Bearer).
    proxied: behind theramin's Caddy (--login caddy), which addresses every request to this server's own 127.0.0.1
    address and says the address the browser used in X-Forwarded-Host (its own, replacing any the client sent): a
    POST's Origin must match that one."""
    allowed = {n.lower() if ":" in n else f"{n.lower()}:{port}" for n in names}
    cookie = f"th_case_query_{port}"

    class Handler(BaseHTTPRequestHandler):
        def _logged_in(self, url) -> bool:
            """True, or a response (log in, or the login page) has been sent."""
            if not token:
                return True
            given = parse_qs(url.query).get("token", [None])[-1]
            if given is not None and hmac.compare_digest(given.encode(), token.encode()):
                rest = urlencode([(k, v) for k, v in parse_qsl(url.query) if k != "token"])
                self.send_response(303)
                # Lax: sent when a link from the summary opened as a file is followed, never on another site's POST
                self.send_header("Set-Cookie", f"{cookie}={token}; Path=/; HttpOnly; SameSite=Lax")
                self.send_header("Location", url.path + (f"?{rest}" if rest else ""))
                self.send_header("Content-Length", "0")
                self.end_headers()
                return False
            # Read by hand: SimpleCookie drops every cookie after one it can't parse (JSON, a space), and other
            # servers on this address (Kibana) set those.
            mine = [c.split("=", 1)[1].strip() for c in self.headers.get("Cookie", "").split(";")
                    if "=" in c and c.split("=", 1)[0].strip() == cookie]
            auth = self.headers.get("Authorization", "")
            for v in (*mine, auth[7:] if auth.lower().startswith("bearer ") else None):
                if v and hmac.compare_digest(v.encode(), token.encode()):
                    return True
            if self.command == "POST" or re.search(r"/(ask|record|llm)(/|$)", url.path):  # also /cases/<name>/ask...
                self._json(401, {"error": "Log in first: open the link th_case_query.py printed (/?token=...)"})
            else:
                self._send(401, "text/html", "<!doctype html><title>Log in</title><p>Log in first: open the link that ends in "
                                             "<code>/?token=...</code> once in this browser, then this page again.</p>"
                                             "<p>Where to find it: <code>sudo theramin</code>, the case server's option, "
                                             "then <b>4</b> (login link) -- or, on the server, "
                                             "<code>sudo cat /var/lib/theramin-cases/token</code> and add it to this "
                                             "address as <code>?token=</code>. A server started by hand with "
                                             "th_case_query.py printed the link when it started.</p>")
            return False

        def do_GET(self):  # noqa: N802
            host = self.headers.get("Host", "").lower()
            if host not in allowed:
                return self._send(403, "text/plain", f"Not answering requests addressed to {host!r}: start th_case_query.py "
                                                     f"with --name for that name or address.\n")
            url = urlsplit(self.path)
            if not self._logged_in(url):
                return
            q = {k: v[-1] for k, v in parse_qs(url.query).items()}
            a, path, redirect = resolve(app, url.path)
            if redirect:
                return self._redirect(redirect + (f"?{url.query}" if url.query else ""))
            if a is None:
                return self._send(404, "text/plain", "No such case.\n")
            if path == "/reference" or path.startswith("/reference/"):
                return self._reference(path)
            if path == "/":
                if isinstance(a, CaseRoot):
                    return self._send(200, "text/html", a.index())
                body, kind = a.home_page()
                if kind == "redirect":
                    return self._redirect(body)
                if kind == "summary":
                    return self._send_summary(*body, fresh=q.get("original") != "1")
                return self._send(200, "text/html", body, _PAGE_CSP)
            if path == "/query" and not isinstance(a, CaseRoot):
                return self._send(200, "text/html", a.index())
            if path == "/jsonl" and not isinstance(a, CaseRoot):
                status, body = a.jsonl(q)
                return self._send(status, "text/html", body)
            if path == "/evidence" and not isinstance(a, CaseRoot):
                status, body = a.jsonl({**q, "view": "evidence"})
                return self._send(status, "text/html", body)
            if path == "/image" and not isinstance(a, CaseRoot):
                status, got = a.image(q)
                if status != 200:
                    return self._send(status, "text/plain", got)
                return self._image(got)
            if path == "/download" and not isinstance(a, CaseRoot):
                status, got = a.download(q)
                if status != 200:
                    return self._send(status, "text/plain", got)
                if isinstance(got, tuple):
                    return self._download_member(*got)
                return self._download(got)
            if path == "/whoami":   # the summary's flags say who made them
                return self._json(200, {"user": self._user() or None})
            if path == "/case-info" and not isinstance(a, CaseRoot):
                return self._json(200, a.case_info_get())
            if path == "/report/saved" and not isinstance(a, CaseRoot):
                from theramin_core.core.case_report import report_export as rx
                return self._json(200, {"saved": rx.saved(a.reports_dir()), "pdf": bool(rx.find_chrome()),
                                        "where": str(a.reports_dir())})
            if path == "/report/file" and not isinstance(a, CaseRoot):
                from theramin_core.core.case_report import report_export as rx
                f = rx.saved_file(a.reports_dir(), q.get("name", ""))
                if f is None:
                    return self._send(404, "text/plain", "No such saved report.\n")
                return self._download(f)
            if path.startswith("/summary/"):
                src = a.summary_source(path[len("/summary/"):])
                if src is None:
                    return self._send(404, "text/plain", "No such case summary.\n")
                return self._send_summary(*src, fresh=q.get("original") != "1")
            if path in ("/search", "/search.csv") and a.ch:
                filters = parse_qs(url.query).get("f", [])
                if path == "/search":
                    status, body = a.search(q, filters)
                    return self._send(status, "text/html", body)
                status, data = a.search_csv(q, filters)
                self.send_response(status)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="search.csv"')
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                return self.wfile.write(data)
            if path == "/playbook/status" and not isinstance(a, CaseRoot):
                return self._json(200, a.playbook_status())
            if path == "/playbook" and not isinstance(a, CaseRoot):
                status, body = a.playbook(q)
                return self._send(status, "text/html", body)
            if path in ("/queries", "/queries.csv") and not isinstance(a, CaseRoot) and duckdb is not None:
                if path == "/queries":
                    status, body = a.queries(q)
                    return self._send(status, "text/html", body)
                status, data = a.queries_csv(q)
                self.send_response(status)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{re.sub(r"[^a-z0-9_]", "_", q.get("name", "query"))}.csv"')
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                return self.wfile.write(data)
            if path in ("/keywords", "/keywords.csv") and a.ch:
                if path == "/keywords":
                    status, body = a.keywords(q)
                    return self._send(status, "text/html", body)
                status, data = a.keywords_csv(q)
                self.send_response(status)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="keywords.csv"')
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                return self.wfile.write(data)
            if path == "/fs" and not isinstance(a, CaseRoot):
                status, body = a.fs(q)
                return self._send(status, "text/html", body)
            if path.strip("/") in PAGES:
                status, body = a.pivot(path.strip("/"), q)
                return self._send(status, "text/html", body)
            if path == "/record":
                return self._json(*a.record(q.get("doc_id", "")))
            if path == "/ask/status":
                return self._json(200, a.ask_status(self._user(), self._address()))
            m = _ASK_TURN.match(path)
            asker = a.asker_for(self._user(), self._address())[0] if m else None
            if m and asker:
                try:
                    return self._json(200, asker.turn(m.group(1), int(m.group(2))))
                except ASK_ERRORS as exc:
                    return self._json(404, {"error": str(exc)})
            return self._send(404, "text/plain", "Not found.\n")

        def do_POST(self):  # noqa: N802
            # Only this page's own script: the Host check above, a JSON body (another site's form can't send one
            # without a CORS preflight this server never answers) and, when the browser sends one, its own Origin.
            host = self.headers.get("Host", "").lower()
            origin = self.headers.get("Origin")
            seen = self.headers.get("X-Forwarded-Host", "").lower() if proxied else host
            if host not in allowed or (origin and urlsplit(origin).netloc.lower() != seen):
                return self._json(403, {"error": "Not from this server's own pages"})
            if not self._logged_in(urlsplit(self.path)):
                return
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                return self._json(415, {"error": "Send JSON"})
            a, path, _ = resolve(app, urlsplit(self.path).path)
            if a is None:
                return self._json(404, {"error": "No such case"})
            if path != "/ask" and path != "/ask/consent" and not path.startswith(("/llm/", "/keywords/")) and \
                    not (path in ("/report/pdf", "/report/save", "/playbook/run", "/playbook/stop", "/case-info")
                         and not isinstance(a, CaseRoot)):
                return self._json(404, {"error": "Not found"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                # a saved list: up to MAX_TEXT characters; a report: its HTML and Markdown, 4 MB each at most
                limit = 1048576 if path.startswith("/keywords/") else 9437184 if path.startswith("/report/") else \
                    262144 if path == "/case-info" else 65536
                if n > limit:
                    return self._json(413, {"error": f"Too large: at most {limit:,} bytes"})
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("not an object")
            except ValueError:
                return self._json(400, {"error": "Not a JSON object"})
            if path.startswith("/playbook/"):
                return self._json(*a.playbook_post(path, body, self._user(), self._address()))
            if path == "/case-info":
                return self._json(*a.case_info_post(body, self._user()))
            if path.startswith("/keywords/"):
                if not a.ch:
                    return self._json(503, {"error": "Keyword lists need ClickHouse"})
                return self._json(*a.keywords_post(path, body))
            if path.startswith("/report/"):
                status, got, name = a.report_post(path, body)
                if status != 200 or path == "/report/save":
                    return self._json(status, got)
                self.send_response(200)
                self._attachment_headers(name, len(got))
                self.end_headers()
                return self.wfile.write(got)
            if path in ("/llm/mine", "/llm/mine/models"):
                return self._json(*a.mine_post(path, body, self._user(), self._address()))
            if path != "/ask":
                return self._json(*a.llm_post(path, body, self._user()))
            if not a.asker_for(self._user(), self._address())[0]:
                return self._json(503, {"error": a.llm_note or NO_SHARED_LLM})
            try:
                return self._json(200, a.ask(body, self._user(), self._address()))
            except ASK_ERRORS as exc:
                return self._json(409, {"error": str(exc)})

        def _reference(self, path: str):
            if dfir_reference is None:
                return self._send(404, "text/plain", "No local copy of the dfir-scripts reference here.\n")
            if path == "/reference":
                return self._redirect("reference/")
            kind, body, ctype = dfir_reference.serve(unquote(path[len("/reference/"):]))
            if kind == "redirect":
                return self._redirect(body)
            if kind != "file":
                return self._send(404, "text/plain", "Not found.\n")
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", _REFERENCE_CSP)
            self.end_headers()
            self.wfile.write(body)

        def _download(self, path: Path):
            """The file as an attachment, streamed; one byte range (Range: bytes=a-b, a-, -n) for resuming."""
            size = path.stat().st_size
            start, end, status = 0, size - 1, 200
            m = re.fullmatch(r"bytes=(\d*)-(\d*)", self.headers.get("Range", "").strip())
            if m and (m.group(1) or m.group(2)):
                if m.group(1):
                    start = int(m.group(1))
                    end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
                else:
                    start = max(size - int(m.group(2)), 0)
                if start > end or start >= size:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                status = 206
            self.send_response(status)
            self._attachment_headers(path.name, end - start + 1)
            self.send_header("Accept-Ranges", "bytes")
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.end_headers()
            left = end - start + 1
            try:
                with open(path, "rb") as f:
                    f.seek(start)
                    while left > 0:
                        chunk = f.read(min(_DOWNLOAD_CHUNK, left))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        left -= len(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass  # the browser cancelled

        def _image(self, path: Path):
            """A PNG inline (image/png, nosniff, sandboxed), whole."""
            data = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", _DOWNLOAD_CSP)
            self.send_header("Cache-Control", "private, max-age=300")
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _attachment_headers(self, name: str, length: int):
            ascii_name = re.sub(r'[^A-Za-z0-9._ -]', "_", name) or "file"
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{ascii_name}"; '
                                                    f"filename*=UTF-8''{quote(name, safe='')}")
            self.send_header("Content-Length", str(length))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", _DOWNLOAD_CSP)
            self.send_header("Cache-Control", "no-store")

        def _download_member(self, zf, info):
            """A zip's member, decompressed as it is sent (no ranges: a deflate stream can't be entered midway)."""
            with zf:
                self.send_response(200)
                self._attachment_headers(info.filename.rpartition("/")[2], info.file_size)
                self.send_header("Accept-Ranges", "none")
                self.end_headers()
                try:
                    with zf.open(info) as f:
                        while True:
                            chunk = f.read(_DOWNLOAD_CHUNK)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def _redirect(self, location: str):
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _json(self, status: int, obj: Any):
            return self._send(status, "application/json", json.dumps(obj, ensure_ascii=False, default=str))

        def _send_summary(self, path: Path, mark: str, fresh: bool = True):
            """A case summary, its data in the current page unless ?original=1 (fresh): gzip when the browser takes it
            (made once, kept: summary_gzip), else streamed; with an ETag (file version, mark, page), so a browser that
            has this version already gets 304 and nothing more."""
            gz = "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
            key = summary_key(path, mark, fresh)
            etag = summary_etag(key, gz)
            common = [("ETag", etag), ("Cache-Control", "private, no-cache"), ("Vary", "Accept-Encoding, Cookie")]
            if etag in [t.strip() for t in (self.headers.get("If-None-Match") or "").split(",")]:
                self.send_response(304)
                for k, v in common:
                    self.send_header(k, v)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", _SUMMARY_CSP)
            for k, v in common:
                self.send_header(k, v)
            if gz:
                _, data = summary_gzip(path, mark, fresh)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_header("Content-Length", str(summary_length(path, mark, fresh)))
            self.end_headers()
            for chunk in summary_chunks(path, mark, fresh):
                self.wfile.write(chunk)

        def _send(self, status: int, ctype: str, body: str,
                  csp: str = _PAGE_CSP):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", f"{ctype}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", csp)
            self.end_headers()
            self.wfile.write(data)

        def _user(self) -> str:
            """The name the browser logged in with: Caddy's X-Theramin-User, only behind theramin's Caddy and only on a
            request with the token (Caddy adds both and replaces any the client sent); "" otherwise."""
            if not (proxied and token):
                return ""
            auth = self.headers.get("Authorization", "")
            if not (auth.lower().startswith("bearer ") and hmac.compare_digest(auth[7:].encode(), token.encode())):
                return ""
            name = self.headers.get("X-Theramin-User", "")
            return name if USER_NAME.fullmatch(name) else ""

        def _address(self) -> str:
            """The browser's address: behind theramin's Caddy, the X-Forwarded-For Caddy sets (only on a request it
            passed on: with the token and a login name); else the connection's own."""
            if proxied:
                return self.headers.get("X-Forwarded-For", "").split(",")[0].strip() if self._user() else ""
            return self.client_address[0] if self.client_address else ""

        def log_message(self, fmt, *args):
            # behind Caddy every request comes from 127.0.0.1: the login name and the browser's address say who
            user = self._user() if hasattr(self, "headers") else ""
            seen = self.headers.get("X-Forwarded-For", "").split(",")[0].strip() if user else ""
            who = " ".join(x for x in (user, seen) if x) + " " if user else ""
            sys.stderr.write("th_case_query.py: " + who + (fmt % args) + "\n")

    return Handler


def main() -> None:
    if term_colour:
        term_colour.install()   # on a terminal only: the menu's colours (the service's journal stays plain)
    p = argparse.ArgumentParser(description="Serve the case summary's pivots (EVTX, Hayabusa/Sigma alerts, $MFT, USN) "
                                            "from a case's DuckDB files, and the case summary itself.")
    p.add_argument("paths", nargs="*", type=Path, help="A case folder (host folders below it), a host folder, or .duckdb files")
    p.add_argument("--cases-root", type=Path, help="Serve every case folder under this one (e.g. /cases): the list at /, "
                   "each case at /cases/<folder>/, a search across them; folders added later appear without a restart")
    p.add_argument("--case-registry", type=Path, help="--cases-root: also serve the case folders this file lists "
                   "(theramin's /var/lib/theramin/cases.tsv: name, folder, first used; tab separated), wherever they are")
    p.add_argument("--state-dir", type=Path, help="--cases-root: where the server writes each case's Ask log and LLM "
                   "permission (default ~/.local/state/th_case_query); the case folders are only read")
    p.add_argument("--token-file", type=Path, help="Keep the login token in this file (made the first time, mode 0600), "
                   "so the link stays the same across restarts (a service)")
    p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Default {DEFAULT_PORT}, the port the case summary links to")
    p.add_argument("--bind", default="127.0.0.1", help="Address to listen on: 0.0.0.0 for every interface, so other systems "
                                                       "can open it (no authentication). Default 127.0.0.1")
    p.add_argument("--name", action="append", default=[], help="Another name or address browsers use for this machine "
                                                               "(a DNS name, or host:port for a forwarded port); repeatable")
    p.add_argument("--token", default=os.environ.get("TH_CASE_QUERY_TOKEN"),
                   help="The login token (default: TH_CASE_QUERY_TOKEN, else a new one each start when listening beyond "
                        "this machine; on 127.0.0.1, no login unless this is given)")
    p.add_argument("--no-token", action="store_true", help="No login even when listening beyond this machine")
    p.add_argument("--login", choices=("token", "caddy", "settings"), default="token",
                   help="token (default): the login link, as above. caddy: behind theramin's Caddy (user names and "
                        "passwords, HTTPS on --port): listen on 127.0.0.1 and --port + 1 whatever --bind says, and need "
                        "the token, which Caddy sends with every request it lets through (a local user who skips Caddy "
                        "still needs it). settings: TH_CASES_LOGIN from theramin's settings (empty or caddy: caddy)")
    p.add_argument("--clickhouse", metavar="URL", help="The ClickHouse server for /search (th_postprocess.py --clickhouse "
                   "loads it); default $THERAMIN_CLICKHOUSE_URL, else http://127.0.0.1:8123. /search is on when it answers")
    p.add_argument("--no-clickhouse", action="store_true", help="No /search page")
    p.add_argument("--secret-files", action="store_true", help="Case files: also open and download credential material "
                   "(SAM and SECURITY hives and their logs, NTDS.dit, secretsdump output); listed but refused without it")
    p.add_argument("--no-llm", action="store_true", help="No Ask panel, not even the LLM configuration's default profile")
    llm = p.add_argument_group("Ask panel (an LLM investigating the case with read-only tools; case_ask.py)")
    llm.add_argument("--llm", choices=["anthropic", "openai"], help="anthropic: the Claude API (the anthropic package; "
                     "sends the tool results the model reads to Anthropic). openai: a server speaking the OpenAI "
                     "chat API with tools (Ollama, llama.cpp, LM Studio, vLLM). Default: no Ask panel")
    llm.add_argument("--llm-model", help="anthropic: default claude-opus-5-5; openai: required (e.g. qwen3:4b)")
    llm.add_argument("--llm-url", help="openai: the API's base URL; default http://127.0.0.1:11434/v1 (Ollama)")
    llm.add_argument("--llm-key-env", help="The environment variable holding the API key (anthropic: default "
                                            "ANTHROPIC_API_KEY; openai: if the server needs one)")
    llm.add_argument("--llm-profile", nargs="?", const="", metavar="NAME",
                     help="A profile from the LLM configuration instead of the flags above (llm_config.py: "
                          "~/.config/theramin/llm.toml, THERAMIN_LLM_CONFIG or THERAMIN_LLM_*); no NAME: its default")
    llm.add_argument("--llm-check", action="store_true",
                     help="Send one connection check through --llm-profile (or the default profile), print it and exit")
    llm.add_argument("--llm-reasoning", help="openai: a thinking model's reasoning_effort (none turns thinking off; "
                                              "default: the model's own)")
    llm.add_argument("--llm-steps", type=int, default=None, help="Most rounds of tool calls per question; default 25 "
                                                                  "(or the profile's steps)")
    llm.add_argument("--queries", type=Path, action="append", default=[],
                     help="A folder of saved queries (*.sql) for the Ask panel, read after the installed ones and "
                          "~/.config/theramin/queries")
    args = p.parse_args()
    if args.llm_check:
        from theramin_core.core import llm_config
        cfg = llm_config.load()
        for problem in cfg.problems:
            print(f"th_case_query.py: WARNING: {problem}", file=sys.stderr)
        try:
            result = llm_config.check(cfg.get(args.llm_profile or None))
        except llm_config.LLMConfigError as exc:
            sys.exit(f"th_case_query.py: {exc}")
        print(json.dumps(result, indent=1))
        sys.exit(0 if result["ok"] else 1)
    App.secret_files = args.secret_files
    if args.cases_root:
        if args.paths:
            p.error("--cases-root serves every case under it: give no case folders as well")
        if args.llm:
            p.error("--cases-root: choose the LLM with --llm-profile NAME (or the configuration's default), not --llm")
        if not args.cases_root.is_dir():
            p.error(f"--cases-root: not a folder: {args.cases_root}")
    elif not args.paths:
        p.error("give a case folder, host folder or .duckdb file")
    if duckdb is None:
        sys.exit("duckdb is not installed in this Python environment")
    asker = profile = None
    llm_note = ""
    from theramin_core.core import llm_config
    llm_config.apply_keys()  # keys typed in theramin's menu (option 5, then a: llm_keys.env)
    if args.cases_root:
        pass  # each case's App starts its own LLM the first time it is opened (Cases.get)
    elif args.llm:
        try:
            from theramin_core.core import case_ask
        except ImportError:  # installed in /opt/venv/bin
            import th_case_ask as case_ask
        provider = case_ask.provider_from_args(args.llm, args.llm_model, args.llm_url, args.llm_key_env, args.llm_reasoning)
        asker = case_ask.Asker(args.paths, provider, max_steps=max(1, args.llm_steps or 25), query_dirs=args.queries)
    elif args.llm_profile is not None:
        from theramin_core.core import case_ask, llm_config
        cfg = llm_config.load()
        for problem in cfg.problems:
            print(f"th_case_query.py: WARNING: {problem}", file=sys.stderr)
        try:
            profile = cfg.get(args.llm_profile or None)
            provider = profile.build()
        except llm_config.LLMConfigError as exc:
            sys.exit(f"th_case_query.py: {exc}")
        asker = case_ask.Asker(args.paths, provider, max_steps=max(1, args.llm_steps or profile.steps),
                               query_dirs=args.queries)
        for problem in asker.case.query_problems:
            print(f"th_case_query.py: WARNING: {problem}", file=sys.stderr)
    elif not args.no_llm:
        # No flags: the LLM configuration's default profile, if there is one (theramin's menu sets it)
        from theramin_core.core import case_ask
        cfg = llm_config.load()
        if cfg.default:
            try:
                profile = cfg.get()
                asker = case_ask.Asker(args.paths, profile.build(), max_steps=max(1, args.llm_steps or profile.steps),
                                       query_dirs=args.queries)
            except (llm_config.LLMConfigError, case_ask.AskError) as exc:
                profile, llm_note = None, f"The default LLM profile didn't start: {exc}"
        else:
            llm_note = NO_SHARED_LLM
    ch = None
    ch_note = ""
    if not args.no_clickhouse:
        from theramin_core.core import clickhouse_search as cs
        ch = cs.ClickHouse(args.clickhouse)
        try:
            ch_note = f"th_case_query.py: /search: ClickHouse {ch.ping()} at {ch.url}"
        except cs.ClickHouseError as exc:
            if args.clickhouse:  # asked for by name: say so and stop
                sys.exit(f"th_case_query.py: --clickhouse: {exc}")
            ch_note = f"th_case_query.py: no /search page: ClickHouse doesn't answer at {ch.url} ({exc})"
            ch = None
    if args.cases_root:
        state = args.state_dir or Path(os.path.expanduser("~/.local/state/th_case_query"))
        app = Cases(args.cases_root, ch, args.queries, state,
                    args.llm_profile or None, llm=not args.no_llm, registry=args.case_registry)
    else:
        app = App(args.paths, asker, ch, profile, args.queries, llm_note)
        app.follows_config = not args.llm and not args.no_llm
        app.llm_name = args.llm_profile or None
        for problem in app.problems:
            print(f"WARNING: {problem}", file=sys.stderr)
        if not app.hosts:
            sys.exit(f"th_case_query.py: no hosts in {', '.join(map(str, app.dbs)) or 'no .duckdb files found'}")
    # TH_CASES_NAMES: the --name entries as one setting (comma-separated), for a server whose address and port
    # browsers see aren't its own (behind NAT or a forwarded port); behind Caddy they are its certificate's names
    from theramin_core.core.resources import setting
    names = local_names(args.bind) | set(args.name) | {n.strip() for n in setting("TH_CASES_NAMES").split(",") if n.strip()}
    login = args.login
    if login == "settings":
        login = "token" if setting("TH_CASES_LOGIN").strip().lower() == "token" else "caddy"
    public_port = args.port
    if login == "caddy":
        if args.no_token:
            sys.exit("th_case_query.py: --login caddy needs the token (Caddy sends it): not with --no-token")
        args.bind, args.port, names = "127.0.0.1", args.port + 1, {"127.0.0.1", "localhost"}
    local_only = args.bind in ("127.0.0.1", "localhost")
    token = None if args.no_token else (args.token or (token_file(args.token_file) if args.token_file else None)
                                        or (None if local_only and login != "caddy" else secrets.token_urlsafe(18)))
    try:
        server = ThreadingHTTPServer((args.bind, args.port), make_handler(app, args.port, names, token, login == "caddy"))
    except OSError as exc:  # port in use, address not on this machine
        sys.exit(f"th_case_query.py: can't listen on {args.bind}:{args.port}: {exc.strerror or exc}")
    # Listening on one address: only it answers (127.0.0.1 is in names for the Host check, not listened on)
    urls = [f"http://{n}:{args.port}/" if ":" not in n else f"http://{n}/" for n in sorted(names)
            if (n == "127.0.0.1" and args.bind in ("0.0.0.0", "", "127.0.0.1", "localhost"))
            or not (n == "localhost" or n.startswith("127."))]
    if login == "caddy":
        urls = [f"https://<this machine>:{public_port}/ (through Caddy: user name and password)"]
    elif token:
        urls = [u + "?" + urlencode({"token": token}) for u in urls]
    if isinstance(app, Cases):
        names_now = app.names()
        print(f"th_case_query.py: {len(names_now)} case(s) under {app.root} ({', '.join(names_now[:10])}"
              f"{', ...' if len(names_now) > 10 else ''}) -> {'  '.join(urls)} (Ctrl-C stops)", file=sys.stderr)
    else:
        print(f"th_case_query.py: {len(app.hosts)} host(s) ({', '.join(app.hosts)}), {len(app.summaries)} case summary -> "
              f"{'  '.join(urls)} (Ctrl-C stops)", file=sys.stderr)
    if login == "caddy":
        pass
    elif not local_only and not token:
        print("WARNING: listening beyond this machine, with no login (--no-token): anyone who can reach port "
              f"{args.port} can read the case" + (" and ask questions with your LLM" if asker else ""), file=sys.stderr)
    elif not local_only:
        print("th_case_query.py: open a link above once per browser to log in (plain HTTP: the token and the case cross "
              "the network unencrypted)", file=sys.stderr)
    if asker:
        print(f"th_case_query.py: Ask panel: {asker.provider.label}" + (
            "; WARNING: the tool results the model reads (case data) leave this machine"
            if asker.provider.sends_off_machine and not getattr(asker.provider, "private", False) else ""), file=sys.stderr)
    if ch_note:
        print(ch_note, file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
