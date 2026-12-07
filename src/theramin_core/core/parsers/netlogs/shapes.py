"""The shape of a text log, whoever wrote it, and its lines split into named fields.

A shape is how a line holds its values, not which product wrote it: W3C extended (#Fields:, IIS, Windows Firewall),
Zeek (#fields, tab-separated), the access log of Apache, nginx and many proxies (NCSA common or combined), JSON lines, delimited (CSV, TSV, | or ;, with or without a header row), key=value,
CEF, LEEF, or free text. Any of them may come behind a syslog header (RFC 3164, RFC 5424, or an RFC 3339 time as
rsyslog writes it), and a syslog collector's file mixes several: its lines are grouped by the program (the syslog
tag) or, for CEF and LEEF, by the vendor and product, and each group has its own payload shape.

Built from the formats' specs: RFC 3164 and 5424, the W3C extended log file format, Zeek's log writer, Apache's
mod_log_config (common and combined) and mod_ssl's request log, ArcSight's CEF (rev 25) and IBM's LEEF 1.0 and 2.0,
auditd's record format. Checked on real syslog (rsyslog's RFC 3339 form), real Apache 2.4 access, error and mod_ssl
request logs, a real auditd audit.log (CentOS 7), and real CSV and JSON lines; CEF, LEEF and RFC 5424 only on the
specs' own examples so far.
"""
from __future__ import annotations

import bz2
import csv
import gzip
import io
import json
import lzma
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from .audit_tty_keys import NAMED_KEYS

try:
    import zstandard
except ImportError:  # only needed for .zst
    zstandard = None

SAMPLE_LINES = 2000
TAIL_LINES = 500           # a plain file over BIG_FILE is also sampled from its middle and end: a log's kinds of
BIG_FILE = 1024 ** 2       # line change (a 1.6 MB Apache log's sqlmap requests began past its first 2000 lines)
DELIMITERS = (",", "\t", "|", ";")

# --- syslog headers ---------------------------------------------------------------------------------------------
_PRI = r"(?:<(?P<pri>\d{1,3})>)?"
RFC5424 = re.compile(r"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<pid>\S+) (?P<msgid>\S+) "
                     r"(?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(?P<msg>.*)$")
# rsyslog's RFC 3339 form always has the T: a log that starts "2026-11-22 10:00:00 word" (dpkg.log) isn't syslog
RFC3339 = re.compile(r"^" + _PRI + r"(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) "
                     r"(?P<host>[^\s:]+) (?P<msg>.*)$")
# BSD syslog: "Mmm dd hh:mm:ss host msg". Some devices add the year ("Mmm dd yyyy hh:mm:ss") or leave the host out.
RFC3164 = re.compile(r"^" + _PRI + r"(?P<ts>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d(?: \d{4})? "
                     r"\d\d:\d\d:\d\d(?:\.\d+)?)(?::)? (?P<host>[^\s:\[]+(?= ))? ?(?P<msg>.*)$")
PRI_ONLY = re.compile(r"^<(?P<pri>\d{1,3})>(?P<msg>.*)$")
TAG = re.compile(r"^(?P<app>[^\s:\[\]=]{1,64})(?:\[(?P<pid>[^\]]{0,32})\])?: ?(?P<msg>.*)$")
_SD_ELEMENT = re.compile(r"\[([^\s\]=]+)((?:\s+[^\s=\]]+=\"(?:[^\"\\]|\\.)*\")*)\s*\]")
_SD_PARAM = re.compile(r"([^\s=\]]+)=\"((?:[^\"\\]|\\.)*)\"")

# --- payloads ---------------------------------------------------------------------------------------------------
CEF = re.compile(r"CEF:\s?(\d+)\|")
LEEF = re.compile(r"LEEF:(1\.0|2\.0|1|2)\|")
# key=value: a key, =, then a "quoted" value or a value up to the next space (or, in CEF's extension, the next key)
KV_PAIR = re.compile(r"(?:^|[\s,;])([A-Za-z_][\w.\-/()\[\]]{0,63})=(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s,;\"]*)")
_CEF_KEY = re.compile(r"(?:^|\s)([A-Za-z_][\w.\-\[\]]{0,63})=")
_IPV4 = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}"
IPV4 = re.compile(r"(?<![\d.])" + _IPV4 + r"(?![\d.])")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){2,7}(?::|[0-9A-Fa-f]{1,4})(?![\w:])|(?<![\w:])::(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}(?![\w:])")
# Apache's and nginx's access log (mod_log_config's common and combined, NCSA): %h %l %u %t "%r" %>s %b, and
# combined's "%{Referer}i" "%{User-agent}i"; anything after them (a vhost's extra fields) is kept as "extra".
CLF = re.compile(r'^(?P<remote_host>\S+) (?P<remote_logname>\S+) (?P<remote_user>\S+) \[(?P<time_local>[^\]]+)\] '
                 r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}|-) (?P<response_bytes>\d+|-)'
                 r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<user_agent>(?:[^"\\]|\\.)*)")?(?: (?P<extra>.*))?$')
# mod_ssl's request log (Red Hat's ssl.conf: CustomLog logs/ssl_request_log "%t %h %{SSL_PROTOCOL}x %{SSL_CIPHER}x
# \"%r\" %b"): the same fields as the access log's, the time first, the TLS version and cipher, no status
SSL_REQUEST = re.compile(r'^\[(?P<time_local>[^\]]+)\] (?P<remote_host>\S+) (?P<ssl_protocol>\S+) (?P<ssl_cipher>\S+) '
                         r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<response_bytes>\d+|-)(?: (?P<extra>.*))?$')
_REQUEST = re.compile(r"^(?P<method>[A-Z_]{3,20}) (?P<url>\S+)(?: (?P<http_version>[A-Z]+/[\d.]+))?$")
# Apache 2.4's error log (its default ErrorLogFormat): [time] [module:level] [pid N:tid N] [client ip:port] AH01234: msg
APACHE_ERROR = re.compile(r"^\[(?P<timestamp>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d(?:\.\d+)? \d{4})\] "
                          r"\[(?P<module>[\w-]*):(?P<level>\w+)\] \[pid (?P<pid>\d+)(?::tid (?P<tid>\d+))?\]"
                          r"(?: \[client (?P<client>[^\]]+)\])?(?: (?P<code>AH\d{5}))?:? ?(?P<message>.*)$")


def parse_clf(line: str) -> Optional[dict]:
    m = CLF.match(line) or SSL_REQUEST.match(line)
    if not m:
        return None
    rec = {k: v for k, v in m.groupdict().items() if v not in (None, "-", "")}
    r = _REQUEST.match(m["request"] or "")
    if r:
        rec.update({k: v for k, v in r.groupdict().items() if v})
    sq = re.match(r"^([A-Z_]+):([A-Z_]+)$", rec.get("extra", ""))  # Squid adds %Ss:%Sh: TCP_MISS:DIRECT, TCP_DENIED:NONE
    if sq:
        rec.pop("extra")
        rec["cache_result"], rec["hierarchy"] = sq[1], sq[2]
    return rec


# The time at the start of a free text line (dpkg.log, OpenVPN's, many appliances' own log files)
LEAD_TIME = re.compile(r"^\[?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|\s?[+-]\d\d:?\d\d)?|"
                       r"\d\d/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}|"  # Apache's
                       r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d|"
                       r"\d\d?/\d\d?/\d{4}[ ,]+\d\d?:\d\d:\d\d(?: ?[AP]M)?|"   # Windows setup logs: [08/23/2015 14:25:57]
                       r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d "
                       r"\d\d:\d\d:\d\d(?:\.\d+)? \d{4})\]?[\s:]+")
NAME_LIKE = re.compile(r"^[A-Za-z_@#(][\w .()/#@:\-\[\]]{0,63}$")


@dataclass
class Group:
    """One kind of line in a file: its shape and the fields of the lines sampled."""
    key: str                                  # e.g. "csv", "syslog:sshd", "syslog:cef:Fortinet/FortiGate"
    shape: str                                # w3c, zeek, json, csv, kv, cef, leef, text
    syslog: Optional[str] = None              # rfc5424, rfc3339, rfc3164, pri (the header in front, if any)
    delimiter: Optional[str] = None
    header: Optional[list] = None             # column names (csv with a header, w3c, zeek)
    has_header_row: bool = False
    lines: int = 0
    records: list = field(default_factory=list)   # dicts of field -> value (strings), up to the sample size
    texts: list = field(default_factory=list)     # free text lines (shape text), for templates
    hosts: Counter = field(default_factory=Counter)  # syslog host names
    no_year: bool = False                     # RFC 3164 time with no year
    meta: dict = field(default_factory=dict)  # W3C's and Zeek's # lines (Software, Time Format, path)
    mode: Optional["Mode"] = None             # how its file is read: the loader reads every line the same way


def is_text_file(path: Path) -> bool:
    """False for a file that is plainly binary (a NUL in its first 8 KB once uncompressed)."""
    try:
        with open_lines(path) as lines:
            head = "".join(l for _, l in zip(range(50), lines))
    except (OSError, EOFError, ValueError, RuntimeError):
        return False
    return "\x00" not in head[:8192]


class open_lines:
    """A log's lines (plain, .gz, .bz2, .xz or .zst), newline removed, undecodable bytes kept as surrogates."""

    def __init__(self, path: Path, offset: int = 0):
        self.path, self.offset, self._fh = Path(path), offset, None

    def __enter__(self) -> Iterator[str]:
        p, name = self.path, self.path.name.lower()
        if name.endswith(".gz"):
            raw = gzip.open(p, "rb")
        elif name.endswith(".bz2"):
            raw = bz2.open(p, "rb")
        elif name.endswith(".xz"):
            raw = lzma.open(p, "rb")
        elif name.endswith(".zst"):
            if zstandard is None:
                raise RuntimeError("zstandard isn't installed")
            raw = zstandard.ZstdDecompressor().stream_reader(open(p, "rb"), closefd=True)
        else:
            raw = open(p, "rb")
            if self.offset:
                raw.seek(self.offset)
                raw.readline()  # to the start of the next whole line
        self._fh = io.TextIOWrapper(raw, encoding="utf-8", errors="surrogateescape", newline="")
        return (line.rstrip("\r\n") for line in self._fh)

    def __exit__(self, *exc) -> None:
        if self._fh:
            self._fh.close()


def sample_lines(path: Path, n: int = SAMPLE_LINES) -> list[str]:
    """Up to n lines from the start; for a big plain file, TAIL_LINES more from its middle and from its end."""
    out = []
    with open_lines(path) as lines:
        for line in lines:
            out.append(line)
            if len(out) >= n:
                break
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    plain = not path.name.lower().endswith((".gz", ".bz2", ".zst", ".xz"))
    if plain and size > BIG_FILE and len(out) >= n:
        for offset in (size // 2, max(0, size - 256 * TAIL_LINES)):
            with open_lines(path, offset) as lines:
                out.extend(l for _, l in zip(range(TAIL_LINES), lines))
    return out


# --- syslog -----------------------------------------------------------------------------------------------------
_OCTAL = re.compile(r"#([0-3][0-7]{2})")


def unescape_rsyslog(msg: str) -> str:
    """rsyslog writes a message's control characters as #ooo (octal): Snare's tabs arrive as #011."""
    if "#0" not in msg:
        return msg
    return _OCTAL.sub(lambda m: chr(int(m[1], 8)) if int(m[1], 8) < 32 else m[0], msg)


def split_syslog(line: str) -> Optional[tuple[str, dict, str]]:
    """(header kind, its fields, the message) for a line with a syslog header, else None."""
    hit = _split_syslog(line)
    if hit:
        return hit[0], hit[1], unescape_rsyslog(hit[2])
    return None


def _split_syslog(line: str) -> Optional[tuple[str, dict, str]]:
    m = RFC5424.match(line)
    if m:
        head = {"syslog.timestamp": m["ts"], "syslog.host": m["host"], "syslog.app": m["app"],
                "syslog.pid": m["pid"], "syslog.msgid": m["msgid"], "syslog.pri": m["pri"]}
        head = {k: v for k, v in head.items() if v not in (None, "-")}
        if m["sd"] != "-":
            for sd_id, params in _SD_ELEMENT.findall(m["sd"]):
                for k, v in _SD_PARAM.findall(params):
                    head[k] = re.sub(r"\\([\"\\\]])", r"\1", v)
        msg = m["msg"]
        if msg.startswith("\ufeff"):  # RFC 5424's BOM before a UTF-8 message
            msg = msg[1:]
        return "rfc5424", head, msg
    for kind, rx in (("rfc3339", RFC3339), ("rfc3164", RFC3164)):
        m = rx.match(line)
        if m:
            head = {"syslog.timestamp": m["ts"], "syslog.pri": m["pri"], "syslog.host": m["host"]}
            msg = m["msg"]
            if head["syslog.host"] and head["syslog.host"].endswith(":"):
                head["syslog.host"] = head["syslog.host"][:-1]
            t = TAG.match(msg)
            if t and not CEF.match(msg) and not LEEF.match(msg):
                head["syslog.app"], head["syslog.pid"], msg = t["app"], t["pid"], t["msg"]
            return kind, {k: v for k, v in head.items() if v}, msg
    m = PRI_ONLY.match(line)
    if m:
        return "pri", {"syslog.pri": m["pri"]}, m["msg"]
    return None


# --- payloads ---------------------------------------------------------------------------------------------------
def _unescape_cef(v: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "r": "\r"}.get(m[1], m[1]), v)


def parse_cef(text: str) -> Optional[dict]:
    """CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension. The header's
    | may be escaped as \\|; the extension's values run to the next key=, and = in a value is \\=. A custom field's
    label (cs1Label=Rule) names its value (cs1=allow-dns -> Rule=allow-dns)."""
    m = CEF.search(text)
    if not m:
        return None
    parts, cur, i, s = [], [], m.end(), text
    while i < len(s) and len(parts) < 6:
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            cur.append(s[i + 1]); i += 2; continue
        if c == "|":
            parts.append("".join(cur)); cur = []; i += 1; continue
        cur.append(c); i += 1
    if len(parts) < 6:
        return None
    rec = dict(zip(("cef.vendor", "cef.product", "cef.version", "cef.signature_id", "cef.name", "cef.severity"), parts))
    rec["cef.format_version"] = m[1]
    ext = s[i:]
    keys = [k for k in _CEF_KEY.finditer(ext) if not _escaped(ext, k.start(1))]
    for n, k in enumerate(keys):
        end = keys[n + 1].start() if n + 1 < len(keys) else len(ext)
        rec[k[1]] = _unescape_cef(ext[k.end():end].strip())
    _relabel(rec, ("cs", "cn", "cfp", "c6a", "flexString", "flexNumber", "flexDate", "deviceCustomDate",
                   "deviceCustomIPv6Address", "deviceCustomFloatingPoint", "deviceCustomNumber", "deviceCustomString"))
    return rec


def _escaped(s: str, i: int) -> bool:
    n = 0
    while i - 1 - n >= 0 and s[i - 1 - n] == "\\":
        n += 1
    return n % 2 == 1


def _relabel(rec: dict, prefixes: tuple) -> None:
    for k in [k for k in rec if k.endswith("Label")]:
        base = k[:-5]
        if base in rec and base.startswith(prefixes) and rec[k]:
            rec[rec[k]] = rec.pop(base)
            del rec[k]


def parse_leef(text: str) -> Optional[dict]:
    """LEEF:1.0|Vendor|Product|Version|EventID|<tab-separated key=value>; LEEF:2.0 adds a sixth header field, the
    delimiter between attributes (a character, or x09 / 0x09 as hex), tab when empty."""
    m = LEEF.search(text)
    if not m:
        return None
    version = m[1]
    rest = text[m.end():]
    n_head = 5 if version.startswith("2") else 4
    parts = rest.split("|", n_head)
    if len(parts) <= n_head - 1:
        return None
    rec = dict(zip(("leef.vendor", "leef.product", "leef.version", "leef.event_id"), parts[:4]))
    rec["leef.format_version"] = version
    delim = "\t"
    if version.startswith("2"):
        d = parts[4] if len(parts) > 4 else ""
        if re.fullmatch(r"(0?x)[0-9A-Fa-f]{1,4}", d):
            delim = chr(int(d.split("x")[1], 16))
        elif d:
            delim = d[0]
    attrs = parts[n_head] if len(parts) > n_head else ""
    if delim not in attrs:  # no delimiter in the line (some senders use spaces): its key=value pairs
        rec.update({k: _unquote(v) for k, v in KV_PAIR.findall(attrs)})
        return rec
    for p in attrs.split(delim):
        if "=" in p:
            k, v = p.split("=", 1)
            rec[k.strip()] = v
    return rec


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return re.sub(r"\\([\"\\])", r"\1", v[1:-1])
    return v


_NESTED = re.compile(r"\[(?=[^\]]*\b[A-Za-z_]\w*=)(?:[^\]\"]|\"[^\"]*\")*\]")


# auditd (audit.log): every record's time and serial number in msg=audit(<Unix seconds>.<ms>:<serial>):
AUDIT_MSG = re.compile(r"^audit\((\d{9,11}(?:\.\d+)?):(\d+)\):?$")
# auditd's "untrusted" string fields (auparse's interpretations): written "quoted", or as hex when the value holds a
# space, a quote or a control character (a sudo command's cmd=, proctitle='s arguments split by NULs)
AUDIT_HEX_FIELDS = {"acct", "cmd", "comm", "cwd", "data", "dir", "exe", "file", "name", "new", "ocomm", "old", "path",
                    "proctitle", "watch", "key", "new-disk", "old-disk", "new-chardev", "old-chardev", "vm"}
_HEX = re.compile(r"^(?:[0-9A-F]{2})+$")


def _audit_hex(v: str) -> Optional[str]:
    """An auditd hex value as its text (NULs as spaces), or None when it doesn't decode to text."""
    if not _HEX.match(v):
        return None
    try:
        t = bytes.fromhex(v).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    t = t.replace("\x00", " ").strip()
    return t if t and all(c.isprintable() or c in "\t\n" for c in t) else None


# A TTY record's keystrokes (pam_tty_audit: type=TTY data=<hex>; bash's own: type=USER_TTY data="<text>") as
# auparse's print_tty_data shows them (aureport --tty, ausearch -i): "printable runs" and <named keys>, comma-joined
_TTY_KEYS: dict[int, list[tuple[bytes, str]]] = {}
for _seq, _name in NAMED_KEYS:
    _TTY_KEYS.setdefault(_seq[0], []).append((_seq, _name))
# SELinux's verdict before the pairs (AVC; USER_AVC inside its msg='...'): avc:  denied  { read write } for ...
AUDIT_AVC = re.compile(r"\bavc:\s+(denied|granted)\s+\{\s*([^}]*?)\s*\}")
AUDIT_AVC_NOTICE = re.compile(r"\bavc:\s+received (\w+) notice \((\w+)=(\w+)\)")


def audit_tty_keys(raw: str) -> str:
    """auparse's print_tty_data: a value that isn't all hex as it is; else its bytes, each named key sequence (the
    first in NAMED_KEYS' order that matches) as <name>, and the runs between them quoted, other control and non-ASCII
    bytes as \\ooo, backslash and quote escaped."""
    if not all(c in "0123456789abcdefABCDEF" for c in raw):
        return raw
    if len(raw) < 2:
        return ""
    data = bytes.fromhex(raw[:len(raw) // 2 * 2])
    out: list[str] = []
    run: Optional[list[str]] = None
    i = 0
    while i < len(data):
        c, name = data[i], None
        if not (c >= 0x20 and (c < 0x7F or c >= 0xA0)):
            for seq, nm in _TTY_KEYS.get(c, ()):
                if data.startswith(seq, i):
                    name, i = nm, i + len(seq)
                    break
        if name is not None:
            if run is not None:
                out.append('"' + "".join(run) + '"')
                run = None
            out.append(f"<{name}>")
            continue
        if run is None:
            run = []
        run.append(f"\\{c >> 6 & 7}{c >> 3 & 7}{c & 7}" if c < 0x20 or c > 0x7E else ("\\" + chr(c) if chr(c) in '\\"' else chr(c)))
        i += 1
    if run is not None:
        out.append('"' + "".join(run) + '"')
    return ",".join(out)


def parse_kv(text: str) -> Optional[dict]:
    """key=value pairs, when there are at least three and they cover most of the line. A bracketed group of pairs
    (iptables quotes the packet an ICMP error is about: [SRC=... DST=... SPT=... DPT=...]) is kept whole as
    "nested", so its addresses and ports aren't taken for the line's own. A value in single quotes holding pairs
    itself (auditd's msg='op=PAM:session_open acct="bob" exe="/usr/sbin/sshd" addr=203.0.113.9 res=success') gives
    its pairs to the record. An auditd line's msg=audit(...) is its time ("timestamp") and serial number, and its
    hex-encoded strings are decoded."""
    nested = [m[0] for m in _NESTED.finditer(text) if len(KV_PAIR.findall(m[0][1:-1])) >= 2]
    for n in nested:
        text = text.replace(n, " ")
    pairs = KV_PAIR.findall(text)
    if len(pairs) < 3:
        return None
    covered = sum(len(k) + len(v) + 1 for k, v in pairs)
    if covered < 0.6 * len(text.strip()):
        return None
    rec = {}
    lead = KV_PAIR.search(text)
    prefix = text[:lead.start()].strip(" :") if lead else ""
    if prefix and len(prefix) <= 64:  # iptables' --log-prefix ("FW DENY_OUTPUT:", "[UFW BLOCK]") before IN=
        rec["log_prefix"] = prefix
    audit, bare = False, set()   # bare: keys whose value had no quotes (auditd's hex is never quoted)

    def add(k, v):
        if k not in rec:
            rec[k] = _unquote(v)
            if not v.startswith(("'", '"')):
                bare.add(k)

    for k, v in pairs:
        if v.startswith("'") and len(KV_PAIR.findall(v[1:-1])) >= 2:  # a quoted group of pairs: its own
            for ik, iv in KV_PAIR.findall(v[1:-1]):
                add(ik, iv)
            continue
        a = AUDIT_MSG.match(v) if k == "msg" and not audit else None
        if a:
            rec["timestamp"], rec["audit_serial"], audit = a[1], a[2], True
            continue
        add(k, v)
    if audit:
        if rec.get("type") in ("TTY", "USER_TTY") and "data" in rec:  # the keystrokes; data stays as written
            rec["keys"] = audit_tty_keys(rec["data"] if "data" in bare else '"' + rec["data"] + '"')
            bare.discard("data")
        if (m := AUDIT_AVC.search(text)):
            rec["avc_result"], rec["avc_permissions"] = m[1], " ".join(m[2].split())
        elif (m := AUDIT_AVC_NOTICE.search(text)):
            rec["avc_notice"] = f"{m[1]} {m[2]}={m[3]}"
        for k in bare & AUDIT_HEX_FIELDS:
            t = _audit_hex(rec[k])
            if t is not None:
                rec[k] = t
    if nested:
        rec["nested"] = " ".join(n.strip("[] ") for n in nested)
    return rec


def parse_json(text: str) -> Optional[dict]:
    t = text.strip()
    if not t.startswith("{"):
        return None
    try:
        obj = json.loads(t)
    except ValueError:
        return None
    return flatten(obj) if isinstance(obj, dict) else None


def flatten(obj: dict, prefix: str = "") -> dict:
    """Nested objects as dotted keys; lists kept as their JSON text; everything as text."""
    out = {}
    for k, v in obj.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(flatten(v, key + "."))
        elif isinstance(v, list):
            out[key] = json.dumps(v, ensure_ascii=False)
        elif v is None:
            continue
        else:
            out[key] = v if isinstance(v, str) else json.dumps(v)
    return out


def payload_kind(text: str) -> tuple[str, Optional[dict]]:
    """(cef | leef | json | kv | text, its fields)."""
    for kind, fn in (("cef", parse_cef), ("leef", parse_leef), ("json", parse_json), ("clf", parse_clf),
                     ("kv", parse_kv)):  # an access log before key=value: its URLs' queries are a=b pairs
        rec = fn(text)
        if rec is not None:
            return kind, rec
    return "text", None


# --- delimited --------------------------------------------------------------------------------------------------
def split_delimited(line: str, delim: str) -> list[str]:
    try:
        return next(csv.reader([line], delimiter=delim))
    except (csv.Error, StopIteration):
        return line.split(delim)


def find_delimiter(lines: list[str]) -> Optional[tuple[str, int]]:
    """(delimiter, its usual number of fields) when most lines split into the same number (3 or more) of fields."""
    best = None
    sample = [l for l in lines if l.strip()][:500]
    if len(sample) < 2:
        return None
    for d in DELIMITERS:
        if sum(d in l for l in sample) < 0.9 * len(sample):
            continue
        counts = Counter(len(split_delimited(l, d)) for l in sample)
        n, hits = counts.most_common(1)[0]
        share = hits / len(sample)
        if n >= 3 and share >= 0.6 and (best is None or (share, n) > (best[2], best[1])):
            best = (d, n, share)
    return (best[0], best[1]) if best else None


def _value_like(v: str) -> bool:
    v = v.strip()
    return bool(re.fullmatch(r"[-+]?\d+(\.\d+)?", v) or IPV4.fullmatch(v) or re.match(r"\d{4}[-/]\d\d[-/]\d\d", v))


def has_header(rows: list[list[str]]) -> bool:
    """A first row of names: every cell name-like, and some column whose cell below is a number, address or date
    in most rows."""
    if len(rows) < 2:
        return False
    first = [c.strip().strip('"') for c in rows[0]]
    if not all(NAME_LIKE.match(c) for c in first if c) or sum(1 for c in first if c) < 0.8 * len(first):
        return False
    if len(set(first)) < len(first) * 0.9:
        return False
    body = rows[1:200]
    for i in range(len(first)):
        vals = [r[i] for r in body if i < len(r) and r[i].strip()]
        if vals and sum(_value_like(v) for v in vals) >= 0.6 * len(vals):
            return True
    # every column text: a header still when none of its names comes again in its column below
    return not any(first[i] in {r[i].strip().strip('"') for r in body if i < len(r)} for i in range(len(first)))


# --- whole files ------------------------------------------------------------------------------------------------
def _w3c_header(lines: list[str]) -> Optional[tuple[str, list]]:
    """("w3c", fields) for a #Fields: line, ("zeek", fields) for Zeek's #fields (tab-separated)."""
    for line in lines[:40]:
        if line.startswith("#Fields:"):
            return "w3c", line[len("#Fields:"):].split()
        if line.startswith("#fields\t"):
            return "zeek", line.split("\t")[1:]
    return None


@dataclass
class Mode:
    """How every line of one file is read, decided from its sample (detect_mode): the profiler reads its sample in
    this mode, the loader every line in the same one."""
    kind: str                                  # w3c, zeek, json, apache_error, clf, csv, ssv, payload, syslog
    header: Optional[list] = None
    delimiter: Optional[str] = None
    has_header_row: bool = False
    csv_payloads: dict = field(default_factory=dict)   # group key -> delimiter: a group whose messages are CSV


@dataclass
class Item:
    """One line read: its group's key and shape, its fields, and its free text when it has no fields."""
    key: str
    shape: str
    syslog: Optional[str]
    rec: dict
    text: Optional[str] = None
    host: Optional[str] = None
    no_year: bool = False


def detect_mode(lines: list[str]) -> Optional[Mode]:
    lines = [l for l in lines if l.strip()]
    if not lines:
        return None
    w3c = _w3c_header(lines)
    if w3c:
        shape, header = w3c
        return Mode(kind=shape, header=header, delimiter="\t" if shape == "zeek" else " ")
    syslog_hits = [split_syslog(l) for l in lines[:500]]
    if sum(h is not None and h[0] != "pri" for h in syslog_hits) >= 0.6 * len(syslog_hits) or \
            sum(h is not None for h in syslog_hits) >= 0.9 * len(syslog_hits):
        return Mode(kind="syslog")
    n = min(len(lines), 200)
    if sum(parse_json(l) is not None for l in lines[:200]) >= 0.8 * n:
        return Mode(kind="json")
    if sum(APACHE_ERROR.match(l) is not None for l in lines[:200]) >= 0.5 * n:  # stack traces have no header
        return Mode(kind="apache_error")
    if sum(parse_clf(l) is not None for l in lines[:200]) >= 0.8 * n:
        return Mode(kind="clf")
    for kind in ("cef", "leef"):
        if sum(payload_kind(l)[0] == kind for l in lines[:200]) >= 0.8 * n:
            return Mode(kind="payload")
    delim = find_delimiter(lines)
    if delim:
        d, _ = delim
        rows = [split_delimited(l, d) for l in lines]
        if has_header(rows):
            return Mode(kind="csv", delimiter=d, header=[c.strip() for c in rows[0]], has_header_row=True)
        return Mode(kind="csv", delimiter=d, header=[f"col{i + 1}" for i in range(max(len(r) for r in rows))])
    # space-separated with a header row (AWS VPC flow logs, some proxies): only with a header, as free text splits too
    rows = [l.split() for l in lines]
    counts = Counter(len(r) for r in rows[1:500])
    if counts and len(rows[0]) >= 4:
        cols, hits = counts.most_common(1)[0]
        if cols == len(rows[0]) and hits >= 0.9 * (len(rows) - 1) and has_header(rows[:500]):
            return Mode(kind="ssv", delimiter=" ", header=rows[0], has_header_row=True)
    return Mode(kind="payload")


def parse_line(line: str, mode: Mode, state: dict) -> Optional[Item]:
    """One line in its file's mode, or None for a line that holds no record (blank, a W3C # line, a header row).
    state: per file (W3C's header written again after a restart, its # lines)."""
    if not line.strip():
        return None
    k = mode.kind
    if k in ("w3c", "zeek"):
        if line.startswith("#"):
            m = re.match(r"^#([^:\t]+):\s*(.*)$", line) or re.match(r"^#(\S+)\t(.*)$", line)
            if m and m[1] not in ("Fields", "fields", "types"):
                state.setdefault("meta", {}).setdefault(m[1].strip().lower(), m[2].strip())
            if line.startswith("#Fields:") or line.startswith("#fields\t"):  # written again after a restart
                state["header"] = _w3c_header([line])[1]
            return None
        header = state.get("header") or mode.header
        vals = line.split("\t") if k == "zeek" else line.split(" ")
        return Item(k, k, None, {h: v for h, v in zip(header, vals) if v not in ("-", "(empty)", "")})
    if k == "json":
        rec = parse_json(line)
        return Item("json", "json", None, rec) if rec is not None else None
    if k == "apache_error":
        m = APACHE_ERROR.match(line)
        rec = {a: b for a, b in m.groupdict().items() if b} if m else {"message": line}
        return Item("apache_error", "apache_error", None, rec, text=rec.get("message", line))
    if k == "clf":
        rec = parse_clf(line)
        # mod_ssl's request log beside an access log: its own source (its fields overlap the access log's). By the
        # form, not the fields: a connection that never finished its TLS handshake writes - for them
        key = "clf:ssl" if rec is not None and not CLF.match(line) else "clf"
        return Item(key, "clf", None, rec if rec is not None else {"message": line})
    if k in ("csv", "ssv"):
        r = line.split() if k == "ssv" else split_delimited(line, mode.delimiter)
        if mode.has_header_row and [c.strip() for c in r] == mode.header:  # the header row (or again: files joined)
            return None
        return Item(k, "csv", None, {h: v for h, v in zip(mode.header, r) if v.strip() not in ("", "-")})
    head, msg, sys_kind = None, line, None
    if k == "syslog":
        hit = split_syslog(line)
        if hit:
            sys_kind, head, msg = hit
    kind, rec = payload_kind(msg)
    if kind == "text" and sys_kind == "rfc5424" and any(not x.startswith("syslog.") for x in head):
        kind = "sd"  # the fields are in the header's structured data (Juniper's RT_FLOW, many others)
    key = _group_key(kind, rec, head, sys_kind)
    full = dict(head or {})
    text = None
    if rec:
        full.update(rec)
    elif kind == "sd":
        full["syslog.message"] = msg
    else:
        if not sys_kind:
            t = LEAD_TIME.match(msg)
            if t:
                full["timestamp"], msg = t[1], msg[t.end():]
        delim = mode.csv_payloads.get(key)
        if delim:  # a group the sample found to be CSV after its syslog header (Palo Alto, pfSense)
            row = split_delimited(msg, delim)
            full.update({f"col{i + 1}": v for i, v in enumerate(row) if v.strip() not in ("", "-")})
            key, kind = key + ":csv", "csv"
        else:
            full["syslog.message" if sys_kind else "message"] = msg
            text = msg
    no_year = sys_kind == "rfc3164" and not re.search(r" \d{4} ", (head or {}).get("syslog.timestamp", "") + " ")
    return Item(key, kind, sys_kind, full, text=text, host=(head or {}).get("syslog.host"), no_year=no_year)


def read_groups(lines: list[str], max_records: int = SAMPLE_LINES) -> list[Group]:
    """The kinds of line in one file's sample, most lines first; each group keeps the file's mode (.mode)."""
    mode = detect_mode(lines)
    if mode is None:
        return []
    groups: dict[str, Group] = {}
    state: dict = {}
    for line in lines:
        item = parse_line(line, mode, state)
        if item is None:
            continue
        g = groups.get(item.key)
        if g is None:
            g = groups[item.key] = Group(key=item.key, shape=item.shape, syslog=item.syslog,
                                         delimiter=mode.delimiter if mode.kind in ("w3c", "zeek", "csv", "ssv") else None,
                                         header=(state.get("header") or mode.header) if mode.kind in ("w3c", "zeek", "csv", "ssv") else None,
                                         has_header_row=mode.has_header_row)
        g.lines += 1
        if item.host:
            g.hosts[item.host] += 1
        g.no_year = g.no_year or item.no_year
        if len(g.records) < max_records:
            g.records.append(item.rec)
            if item.text is not None:
                g.texts.append(item.text)
    for g in groups.values():
        g.meta = dict(state.get("meta", {}))
        g.mode = mode
        if mode.kind in ("syslog", "payload") and g.shape == "text" and len(g.texts) >= 5:
            before = g.key
            if _delimited_payload(g):
                mode.csv_payloads[before] = g.delimiter
    return sorted(groups.values(), key=lambda g: -g.lines)


def _group_key(kind: str, rec: Optional[dict], head: Optional[dict], syslog: Optional[str]) -> str:
    if kind == "cef":
        name = f"{rec.get('cef.vendor', '')}/{rec.get('cef.product', '')}"
    elif kind == "leef":
        name = f"{rec.get('leef.vendor', '')}/{rec.get('leef.product', '')}"
    else:
        name = (head or {}).get("syslog.app") or ""
        if name.startswith("%"):  # Cisco's %ASA-6-302013: the product, not each message
            name = re.sub(r"-\d+-\d+$", "", name)
    parts = [p for p in ("syslog" if syslog else None, kind if kind != "text" else None, name or None) if p]
    return ":".join(parts) or "text"


def _delimited_payload(g: Group) -> bool:
    """A text group whose messages are delimited values (CSV with no header, after a syslog header): its columns.
    True when it was."""
    delim = find_delimiter(g.texts)
    if not delim or delim[1] < 6:  # a few commas in a sentence aren't a CSV
        return False
    d, _ = delim
    rows = [split_delimited(t, d) for t in g.texts]
    g.shape, g.delimiter = "csv", d
    g.header = [f"col{i + 1}" for i in range(max(len(r) for r in rows))]
    msg_key = "syslog.message" if g.syslog else "message"
    for rec, row in zip(g.records, rows):
        rec.pop(msg_key, None)
        rec.update({k: v for k, v in zip(g.header, row) if v.strip() not in ("", "-")})
    g.key += ":csv"
    g.texts = []
    return True
