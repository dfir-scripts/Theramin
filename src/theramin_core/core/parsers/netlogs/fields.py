"""What a log's fields hold: each one named as a standard field (reference/log_fields.toml), from its name when the
name is known and its values agree, from the words in its name, from its values, or (a CSV with no header) from its
position. Each guess says how it was made, so the analyst knows which to check, and a saved profile's answer always
wins over a guess.
"""
from __future__ import annotations

import ipaddress
import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional

REFERENCE = Path(__file__).resolve().parents[2] / "reference"

# How a guess was made, strongest first: the order decides between two fields that look like the same thing.
HOW_RANK = {"profile": 6, "name": 5, "header": 4, "name words": 3, "values": 2, "position": 1}
CHECK_SHARE = 0.6    # a known name is taken when this share of its values look right
INFER_SHARE = 0.9    # a field is guessed from its values when this share of them look like one kind


def norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


@dataclass(frozen=True)
class Table:
    fields: dict          # standard field -> {"type": ..., "sum": bool}
    exact: dict           # a name lowercased -> its standard fields, the ones with a narrower kind of value first
    loose: dict           # a name with only its letters and digits -> its standard fields, when no other name has it
    questions: list


@lru_cache(maxsize=4)
def load_table(path: Optional[Path] = None) -> Table:
    """A name may be under two fields when their kinds of value differ (iptables' IN=eth0 is an interface, CEF's
    in=2048 bytes): the values decide, the narrower kind tried first."""
    data = tomllib.loads(Path(path or REFERENCE / "log_fields.toml").read_text(encoding="utf-8"))
    fields, exact, loose_all = {}, {}, {}
    for std, spec in data["fields"].items():
        fields[std] = {"type": spec["type"], "sum": bool(spec.get("sum"))}
        for alias in [std] + spec.get("aliases", []):
            for key, into in ((alias.lower(), exact), (norm(alias), loose_all)):
                if std not in into.setdefault(key, []):
                    into[key].append(std)
    text_last = lambda stds: sorted(stds, key=lambda s: fields[s]["type"] == "text")
    exact = {k: text_last(v) for k, v in exact.items()}
    # a punctuation-free name two names share (W3C's s-ip and sip) is no guide; one name under two fields is
    loose = {k: text_last(v) for k, v in loose_all.items() if _one_spelling(k, v, data)}
    return Table(fields, exact, loose, data.get("question", []))


def _one_spelling(key: str, stds: list, data: dict) -> bool:
    """True when every field with this punctuation-free name has it from names that are, lowercased, one."""
    spellings = {a.lower() for std in stds for a in [std] + data["fields"][std].get("aliases", []) if norm(a) == key}
    return len(spellings) == 1 or len(stds) == 1


def lookup_all(name: str, table: Table) -> list[str]:
    """The standard fields a name is known as: the name as written (lowercased) first, as W3C's c-ip and s-ip differ
    from sip; then the name with only its letters and digits."""
    low = name.lower()
    if low in table.exact:
        return table.exact[low]
    if low.startswith("syslog."):  # the header's own fields: syslog.pri is not a severity
        return []
    tail = low.rsplit(".", 1)[-1]  # a JSON log's nested key: event.src_ip
    if tail != low and tail in table.exact:
        return table.exact[tail]
    return table.loose.get(norm(name)) or (table.loose.get(norm(tail), []) if tail != low else [])


def lookup(name: str, table: Table) -> Optional[str]:
    found = lookup_all(name, table)
    return found[0] if found else None


# --- kinds of value ---------------------------------------------------------------------------------------------
_MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
TIME_FORMATS = [  # (label, regex, carries its zone)
    ("ISO 8601 with its zone", re.compile(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d([.,]\d+)?)?\s?(Z|[+-]\d\d:?\d\d|UTC)$"), True),
    ("ISO 8601", re.compile(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d([.,]\d+)?)?$"), False),
    ("yyyy/mm/dd hh:mm:ss", re.compile(r"^\d{4}/\d\d/\d\d[ T]\d\d:\d\d:\d\d(\.\d+)?$"), False),
    ("mm/dd/yyyy hh:mm:ss", re.compile(r"^\d\d?/\d\d?/\d{4}[ ,]+\d\d?:\d\d(:\d\d)?( ?[AP]M)?$", re.I), False),
    ("Apache's dd/Mon/yyyy:hh:mm:ss +zone", re.compile(r"^\[?\d\d/" + _MONTH + r"/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\]?$"), True),
    ("Day Mon dd hh:mm:ss yyyy", re.compile(r"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) " + _MONTH + r" [ \d]\d \d\d:\d\d:\d\d(\.\d+)? \d{4}$"), False),
    ("Mon dd yyyy hh:mm:ss", re.compile(r"^" + _MONTH + r" [ \d]?\d \d{4} \d\d:\d\d:\d\d(\.\d+)?( [A-Z]{2,5})?$"), False),
    ("syslog's Mon dd hh:mm:ss (no year)", re.compile(r"^" + _MONTH + r" [ \d]?\d \d\d:\d\d:\d\d(\.\d+)?$"), False),
    ("Unix seconds", re.compile(r"^(9\d{8}|1\d{9}|2[0-4]\d{8})(\.\d+)?$"), True),
    ("Unix milliseconds", re.compile(r"^(9\d{11}|1\d{12}|2[0-4]\d{11})$"), True),
    ("Unix microseconds", re.compile(r"^(9\d{14}|1\d{15}|2[0-4]\d{14})$"), True),
    ("Unix nanoseconds", re.compile(r"^(9\d{17}|1\d{18}|2[0-4]\d{17})$"), True),
]
_DATE = re.compile(r"^(\d{4}[-/]\d\d[-/]\d\d|\d\d?/\d\d?/\d{4})$")
_CLOCK = re.compile(r"^\d\d:\d\d:\d\d(\.\d+)?$")
_INT = re.compile(r"^\d{1,15}$")
_NUM = re.compile(r"^\d{1,15}(\.\d+)?$")
_IP_PORT = re.compile(r"^\[?([0-9A-Fa-f:.]+?)\]?[:/](\d{1,5})(?:[:/].*)?$")
_MAC = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$|^([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}$")
_HASH = re.compile(r"^(?:(?:md5|sha1|sha256)[:=])?([0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$", re.I)
_URL = re.compile(r"^(https?|ftp|wss?)://\S+$|^/\S*$", re.I)
_DOMAIN = re.compile(r"^(?=.{4,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$")
_HOSTISH = re.compile(r"^[\w.\-]{1,253}$")
_USER = re.compile(r"^[\w.\-$ ]{1,64}\\[\w.\-$ ]{1,64}$|^[\w.+\-']{1,64}@[\w\-]+(\.[\w\-]+)+$")
TRANSPORTS = {"tcp", "udp", "icmp", "icmpv6", "ipv6-icmp", "gre", "esp", "ah", "sctp", "igmp", "ospf", "ipip",
              "l2tp", "pim", "vrrp", "6", "17", "1", "58", "47", "50", "51", "132", "2"}
ACTIONS = {"allow", "allowed", "accept", "accepted", "permit", "permitted", "pass", "passed", "deny", "denied",
           "drop", "dropped", "block", "blocked", "reject", "rejected", "reset", "reset-both", "reset-client",
           "reset-server", "close", "closed", "alert", "detected", "prevent", "prevented", "bypass", "encrypt",
           "decrypt", "start", "end", "timeout", "server-rst", "client-rst", "ip-conn", "built", "teardown",
           "success", "failure", "failed", "open", "opened", "login", "logout", "connect", "disconnect"}
# What a firewall decided: the words that tell an action column from any other word column
VERDICTS = {"allow", "allowed", "accept", "accepted", "permit", "permitted", "pass", "passed", "deny", "denied",
            "drop", "dropped", "block", "blocked", "reject", "rejected", "reset-both", "reset-client", "reset-server"}
DENY_WORDS = {"tcp_denied", "tcp_denied_reply", "udp_denied", "deny", "denied", "drop", "dropped", "block", "blocked", "reject", "rejected", "reset", "reset-both",
              "reset-client", "reset-server", "prevent", "prevented"}
METHODS = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND", "PROPPATCH",
           "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "RPC_IN_DATA", "RPC_OUT_DATA", "BITS_POST"}
WELL_KNOWN_PORTS = {20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 88, 110, 111, 123, 135, 137, 138, 139, 143, 161, 162,
                    389, 443, 445, 465, 500, 514, 587, 636, 853, 993, 995, 1194, 1433, 1521, 1723, 3268, 3306, 3389,
                    4500, 5060, 5432, 5900, 5985, 5986, 8080, 8443, 9200}


def is_ip(v: str) -> bool:
    v = v.strip().strip("[]")
    try:
        ipaddress.ip_address(v.split("%", 1)[0])
        return True
    except ValueError:
        return False


def time_format(v: str) -> Optional[tuple[str, bool]]:
    v = v.strip()
    for label, rx, zoned in TIME_FORMATS:
        if rx.match(v):
            return label, zoned
    return None


def day_month_order(values: list[str]) -> Optional[str]:
    """For n/n/yyyy times: "mm/dd" when a second number is over 12, "dd/mm" when a first one is, None when the
    sample can't tell (every day 12 or under)."""
    firsts, seconds = set(), set()
    for v in values:
        m = re.match(r"^\[?(\d\d?)/(\d\d?)/\d{4}", v.strip())
        if m:
            firsts.add(int(m[1])); seconds.add(int(m[2]))
    if any(n > 12 for n in seconds) and not any(n > 12 for n in firsts):
        return "mm/dd"
    if any(n > 12 for n in firsts) and not any(n > 12 for n in seconds):
        return "dd/mm"
    return None


def looks(kind: str, v: str, strict: bool = True) -> bool:
    """Whether a value looks like one kind. Not strict: the looser test that confirms a known name (any word is a
    user name once the field is called user; a host name needs no dots)."""
    v = v.strip()
    if not v:
        return False
    if kind == "time":
        return time_format(v) is not None
    if kind == "date":
        return bool(_DATE.match(v))
    if kind == "clock":
        return bool(_CLOCK.match(v))
    if kind == "ip":
        return is_ip(v)
    if kind == "ip_port":
        m = _IP_PORT.match(v)
        return bool(m and is_ip(m[1]) and int(m[2]) <= 65535)
    if kind == "port":
        return v.isdigit() and int(v) <= 65535
    if kind == "count":
        return bool(_INT.match(v))
    if kind == "number":
        return bool(_NUM.match(v))
    if kind == "transport":  # a bare protocol number only once the field is named so (a 1 or 6 is any count)
        t = v.lower().split("/", 1)[0]
        return t in TRANSPORTS and (not strict or not t.isdigit())
    if kind == "action":
        if strict:
            return v.lower() in VERDICTS
        return v.lower() in ACTIONS or (not strict and bool(re.match(r"^[\w\-]{2,32}$", v)))
    if kind == "user":
        return bool(_USER.match(v)) if strict else len(v) <= 256
    if kind == "mac":
        return bool(_MAC.match(v))
    if kind == "url":  # a bare /path only once the field is named so (a kernel's root=/dev/... isn't a URL)
        return bool(_URL.match(v)) and (not strict or "://" in v)
    if kind == "domain":
        return (bool(_DOMAIN.match(v)) and not is_ip(v)) if strict else bool(_HOSTISH.match(v)) and not v.isdigit()
    if kind == "method":
        return v.upper() in METHODS
    if kind == "status":
        return bool(re.match(r"^[1-5]\d\d$", v))
    if kind == "hash":
        return bool(_HASH.match(v))
    return True  # text


# The order values are tried in: the narrowest kinds first.
INFER_ORDER = ["time", "ip_port", "ip", "mac", "hash", "url", "transport", "method", "action", "user", "domain",
               "count", "number"]


def infer_kind(values: list[str]) -> str:
    vals = [v for v in values if v and v.strip()]
    if not vals:
        return "empty"
    for kind in INFER_ORDER:
        if sum(looks(kind, v) for v in vals) >= INFER_SHARE * len(vals):
            return kind
    return "text"


# --- the words in a name ----------------------------------------------------------------------------------------
SOURCE_WORDS = {"src", "source", "orig", "client", "from", "local", "sender", "initiator", "caller", "attacker"}
DEST_WORDS = {"dst", "dest", "destination", "resp", "responder", "server", "to", "remote", "target", "victim",
              "peer", "upstream"}
NAT_WORDS = {"nat", "xlate", "xlated", "translated", "mapped", "snat", "dnat"}
SENT_WORDS = {"sent", "tx", "out", "outbound", "upload", "up", "egress", "send"}
RECV_WORDS = {"rcvd", "recv", "received", "rx", "in", "inbound", "download", "down", "ingress", "receive"}


def words(name: str) -> list[str]:
    """A name's words: camelCase, snake_case, dots, dashes and digits split (SrcIPAddr -> src ip addr)."""
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", name)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [w for w in re.split(r"[^A-Za-z]+", s.lower()) if w]


def from_words(name: str) -> Optional[str]:
    """A standard field from the words in a name not in the table (SourceIPv4 -> source.ip, natDstPort ->
    destination.nat.port, BytesFromClient -> source.bytes), or None."""
    w = set(words(name))
    joined = "".join(words(name))
    side = "source" if w & SOURCE_WORDS else "destination" if w & DEST_WORDS else None
    nat = bool(w & NAT_WORDS)
    if w & {"missed", "lost", "dropped", "retrans", "retransmitted", "overhead"}:
        return None  # not what crossed the wire for the connection (Zeek's missed_bytes)
    if w & {"byte", "bytes", "octets", "octet"}:
        if side == "source" or w & SENT_WORDS:
            return "source.bytes"
        if side == "destination" or w & RECV_WORDS:
            return "destination.bytes"
        return "network.bytes"
    if w & {"ip", "ipv", "addr", "address", "ipaddr", "ipaddress", "ips"} or "ipaddr" in joined:
        if side:
            return f"{side}.nat.ip" if nat else f"{side}.ip"
    if w & {"port", "prt"} and side:
        return f"{side}.nat.port" if nat else f"{side}.port"
    if w & {"pkt", "pkts", "packet", "packets"}:
        if side == "source" or w & SENT_WORDS:
            return "source.packets"
        if side == "destination" or w & RECV_WORDS:
            return "destination.packets"
        return "network.packets"
    if w & {"user", "usr", "username", "account"} and not w & {"agent"} and not ("id" in w and "name" not in w):
        return "user.name"
    if w & {"mac"} and side:
        return f"{side}.mac"
    if w & {"country"} and side:
        return f"{side}.geo.country_name"
    if w & {"host", "hostname", "domain", "fqdn"} and side:
        return f"{side}.domain"
    return None


# --- a group's fields -------------------------------------------------------------------------------------------
@dataclass
class Guess:
    name: str                   # the log's own name for it (col7 for a CSV with no header)
    std: Optional[str] = None   # the standard field, or None: kept under its own name
    how: str = ""               # profile, name, header, name words, values, position
    kind: str = "text"          # what its values look like
    filled: float = 0.0         # the share of the sample's records that have it
    distinct: int = 0
    examples: list = field(default_factory=list)
    note: str = ""
    largest: Optional[int] = None   # counts: the largest value in the sample
    p99: Optional[int] = None
    sample: list = field(default_factory=list, repr=False)  # up to 500 of its values, for the guesses by position


def _examples(values: list[str], n: int = 3) -> list[str]:
    return [v if len(v) <= 60 else v[:57] + "..." for v, _ in Counter(values).most_common(n)]


def guess_fields(records: list[dict], positional: bool = False, profile: Optional[dict] = None,
                 table: Optional[Table] = None) -> list[Guess]:
    """One Guess per field of a group's sample records, in the order the fields first appear. profile: a saved
    profile's [fields] (name -> standard field, "" to keep a field as it is)."""
    table = table or load_table()
    order: dict[str, list[str]] = {}
    for rec in records:
        for k, v in rec.items():
            order.setdefault(k, []).append(v if isinstance(v, str) else str(v))
    total = max(len(records), 1)
    out = []
    for name, values in order.items():
        g = Guess(name=name, filled=len(values) / total, distinct=len(set(values)), examples=_examples(values),
                  sample=values[:500])
        g.kind = infer_kind(values)
        knowns = lookup_all(name, table)
        if profile is not None and name in profile:
            g.std, g.how = (profile[name] or None), "profile"
        elif knowns:
            vals = [v for v in values if v.strip()]
            for known in knowns:
                want = table.fields[known]["type"]
                agree = sum(looks(want, v, strict=False) for v in vals)
                if vals and agree >= CHECK_SHARE * len(vals):
                    g.std, g.how = known, "header" if name.startswith("syslog.") else "name"
                    break
                if want == "ip" and g.kind == "ip_port" and known[:-3] + ".ip_port" in table.fields:
                    g.std, g.how = known[:-3] + ".ip_port", "name"  # SonicWall's src=10.0.0.15:51544:X0
                    break
            else:
                if vals:
                    g.note = f"named like {' or '.join(knowns)}, but its values look like {g.kind}"
        if g.std is None and g.how != "profile":
            worded = from_words(name) if not positional else None
            if worded and looks_ok(worded, values, table):
                g.std, g.how = worded, "name words"
            elif not positional and g.filled >= 0.02:  # a rare field's values are too few to name it by
                by_values = {"time": "@timestamp", "transport": "network.transport", "method": "http.request.method",
                             "url": "url.original", "hash": "file.hash", "user": "user.name"}.get(g.kind)
                if by_values:
                    g.std, g.how = by_values, "values"
                elif g.kind in ("ip", "ip_port") and not g.note:
                    g.note = "an address: source or destination?"
        if g.kind in ("count", "number") or (g.std and table.fields.get(g.std, {}).get("type") == "count"):
            nums = sorted(int(float(v)) for v in values if _NUM.match(v.strip()))
            if nums:
                g.largest, g.p99 = nums[-1], nums[min(len(nums) - 1, int(len(nums) * 0.99))]
        if profile is not None and name not in profile and g.how != "profile":
            g.note = (g.note + "; " if g.note else "") + "new: not in the profile"
        out.append(g)
    if positional:
        _by_position(out, table)
    own_time = [g for g in out if g.std is None and g.kind == "time" and not g.name.startswith("syslog.")] + \
        [g for g in out if g.std == "@timestamp" and not g.name.startswith("syslog.")]
    for g in out:  # the record's own time beats the syslog header's (when it was sent, often with no year or zone)
        if g.name == "syslog.timestamp" and g.std == "@timestamp" and own_time and g.how != "profile":
            g.std, g.how = None, ""
            g.note = f"the record's own time ({own_time[0].name}) is used"
            if own_time[0].std is None:
                own_time[0].std, own_time[0].how = "@timestamp", own_time[0].how or "values"
    _settle(out, table)
    return out


def looks_ok(std: str, values: list[str], table: Table) -> bool:
    want = table.fields.get(std, {}).get("type", "text")
    vals = [v for v in values if v.strip()]
    return bool(vals) and sum(looks(want, v, strict=False) for v in vals) >= CHECK_SHARE * len(vals)


def _by_position(out: list[Guess], table: Table) -> None:
    """A CSV with no header: its columns by what their values are and where they are. Addresses in order are the
    source, the destination, then their NAT addresses (Palo Alto's and pfSense's order); the first column of mostly
    high (ephemeral) numbers after them the source port and the next of mostly well-known ports the destination
    port. Weak guesses: the profile is where they are put right."""
    unnamed = [g for g in out if g.std is None]
    ips = [g for g in unnamed if g.kind == "ip"]
    for g, std in zip(ips, ["source.ip", "destination.ip", "source.nat.ip", "destination.nat.ip"]):
        g.std, g.how = std, "position"
    for g in unnamed:
        if g.std is None and g.kind in ("time", "transport", "action", "method", "url", "hash", "user", "mac"):
            g.std = {"time": "@timestamp", "transport": "network.transport", "action": "event.action",
                     "method": "http.request.method", "url": "url.original", "hash": "file.hash",
                     "user": "user.name", "mac": "source.mac"}[g.kind]
            g.how = "position"
    if not ips:
        return
    # ports come in pairs, next to each other: a column of mostly ephemeral numbers (1024 and up), then one of
    # mostly well-known ports. The first pair is the source and destination port, the second their NAT ports.
    def ints(g):
        return [int(v) for v in g.sample if v.strip().isdigit()]
    after = out[out.index(ips[0]) + 1:]
    pairs = []
    for a, b in zip(after, after[1:]):
        if a.std is not None or b.std is not None or a.kind != "count" or b.kind != "count":
            continue
        va, vb = ints(a), ints(b)
        if not va or not vb or max(va) > 65535 or max(vb) > 65535:
            continue
        if sum(v >= 1024 for v in va) >= 0.8 * len(va) and a.distinct >= 2 and \
                sum(v in WELL_KNOWN_PORTS for v in vb) >= 0.5 * len(vb):
            pairs.append((a, b))
    names = [("source.port", "destination.port"), ("source.nat.port", "destination.nat.port")]
    for (a, b), (sa, sb) in zip(pairs, names):
        a.std, a.how, b.std, b.how = sa, "position", sb, "position"
    for g in out:
        if g.std is None and g.kind == "count" and g.largest is not None and g.largest >= 100_000:
            g.note = g.note or "a large count: bytes?"


def _settle(out: list[Guess], table: Table) -> None:
    """Two fields named as one standard field: both kept when its values add up (bytes), else the stronger guess
    (then the earlier field) keeps it and the other is kept under its own name."""
    taken: dict[str, Guess] = {}
    for g in sorted(out, key=lambda g: -HOW_RANK.get(g.how, 0)):
        if g.std is None or table.fields.get(g.std, {}).get("sum"):
            continue
        if g.std in taken:
            g.note = (g.note + "; " if g.note else "") + f"also looks like {g.std} ({taken[g.std].name} has it)"
            g.std, g.how = None, ""
        else:
            taken[g.std] = g


def answers(guesses: list[Guess], table: Optional[Table] = None) -> list[tuple[str, bool, str]]:
    """(question, can it be answered, what it uses or what is missing) for each of the table's questions."""
    table = table or load_table()
    have = {g.std for g in guesses if g.std}
    out = []
    for q in table.questions:
        used, missing = [], []
        for alternatives in q["needs"]:
            hit = [a for a in alternatives if a in have]
            (used if hit else missing).append(hit[0] if hit else " or ".join(alternatives))
        out.append((q["title"], not missing, ", ".join(used) if not missing else "needs " + "; ".join(missing)))
    return out


def tool_agents(records: list[dict], guesses: list[Guess]) -> Counter:
    """User agents of scanners and scripts in the sample (sqlmap, nikto, curl, python...): the IIS parser's list."""
    from theramin_core.core.parsers.webserver.iis_log_parser import TOOL_AGENT
    ua = next((g.name for g in guesses if g.std == "user_agent.original"), None)
    found = Counter()
    if ua:
        for r in records:
            v = r.get(ua)
            if isinstance(v, str) and TOOL_AGENT.search(v):
                found[v[:80]] += 1
    return found


def deny_share(records: list[dict], guesses: list[Guess]) -> Optional[float]:
    """The share of records whose action is a deny, drop, block or reset, when the log has an action."""
    act = next((g.name for g in guesses if g.std == "event.action"), None)
    if act:
        vals = [str(r[act]).lower() for r in records if act in r]
        return sum(v in DENY_WORDS for v in vals) / len(vals) if vals else None
    rule = next((g.name for g in guesses if g.std == "rule.name"), None)  # iptables: only its prefix says it
    if not rule:
        return None
    vals = [str(r[rule]).lower() for r in records if rule in r]
    if not vals:
        return None
    words = [set(re.split(r"[^a-z]+", v)) for v in vals]
    return sum(bool(w & {"deny", "denied", "drop", "dropped", "block", "blocked", "reject", "rejected"}) for w in words) / len(vals)


# --- free text --------------------------------------------------------------------------------------------------
_MASKS = [
    (re.compile(r"\"[^\"]*\""), '"<S>"'),
    # times before addresses: Apache's 23/Aug/2015:14:46:24 -0700 and a clock's 14:46:24 look like IPv6 otherwise
    (re.compile(r"\b\d\d?/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d(?: [+-]\d{4})?|\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\S*|"
                r"\b\d\d:\d\d:\d\d(?:[.,]\d+)?\b"), "<TIME>"),
    (re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:[:/#]\d{1,5})?(?![\w.])"), "<IP>"),
    (re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}(?![\w:])|(?<![\w:])[0-9A-Fa-f:]*::[0-9A-Fa-f:]+"), "<IP>"),
    (re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), "<MAC>"),
    (re.compile(r"\b[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+\b"), "<USER>"),
    (re.compile(r"\b0x[0-9A-Fa-f]+\b|\b(?=[0-9A-Fa-f]*\d)[0-9A-Fa-f]{8,}\b"), "<HEX>"),
    (re.compile(r"(?<![A-Za-z0-9_])\d+(?:\.\d+)*(?![A-Za-z0-9_])"), "<N>"),
]
# A user name in free text: user=X, "for user X" / "for invalid user X" (PAM, sshd), "for X from" (sshd's
# "Failed password for root from ...")
_TEXT_USER = re.compile(r"\b(?:user|username|usr|login|account)=['\"]?([\w.\-\\@$]{1,64})|"
                        r"\bfor (?:invalid |illegal )?user ['\"]?([\w.\-\\@$]{1,64})|"
                        r"\bfor ([\w.\-\\@$]{1,64}) from\b", re.I)


def template(text: str) -> str:
    for rx, rep in _MASKS:
        text = rx.sub(rep, text)
    return text[:160]


def templates(texts: list[str], top: int = 5) -> tuple[list[tuple[int, str, str]], int]:
    """([(lines, template, an example)], how many templates) for free text lines."""
    count, example = Counter(), {}
    for t in texts:
        k = template(t)
        count[k] += 1
        example.setdefault(k, t)
    return [(n, k, example[k][:200]) for k, n in count.most_common(top)], len(count)


def text_indicators(texts: list[str]) -> dict:
    """Addresses and user names in free text: what a text log can still give the case's pivots."""
    ips, users = Counter(), Counter()
    for t in texts:
        for m in re.finditer(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", t):
            if is_ip(m[0]):
                ips[m[0]] += 1
        for m in _TEXT_USER.finditer(t):
            name = next(x for x in m.groups() if x).rstrip(".,;:(")
            if not is_ip(name):  # dhcpd's "DHCPREQUEST for 10.3.59.54 from ..."
                users[name] += 1
    return {"ips": ips, "users": users}
