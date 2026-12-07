"""RDP connections across the case (the summary's "RDP connections" page): every host's RDP events and RDP client
history (rdp_section's rows) joined into one picture -- nodes (the case's hosts, and the addresses and names outside
it) and connections between them, each with its evidence kept per host that recorded it, so the page can leave out
hosts removed from the summary and show one host's connections.

How an address or name becomes a node, in this order:
  - local: no address, LOCAL, -, loopback, :: (the console, or a session on the host itself): not a connection;
  - an ID (a GUID where a server name would be: RDPClient 1024 for a Hyper-V VMConnect session or a cloud desktop):
    one node per host for all of them, "IDs, not server names";
  - an IPv4/IPv6 address the recording host has itself (its interfaces, its "own address" in the event logs): itself;
  - an address whose client names (4778/4779 ClientName, 4624/4625 WorkstationName -- only when it isn't the
    recording host's own name: for logon type 10, WorkstationName is often the server's) name a case host: that host;
  - an address another case host has: that host, unless the names seen with it name something else -- addresses are
    reused across networks (one case can hold several incidents), so a name wins, and the node says so;
  - a name (RDP client history, RDPClient 1024): a case host when its first label is the host's name, else outside;
  - anything else: an outside node, named after the client names seen with it.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from typing import Optional

# Event IDs by what they show (rdp_section's rows; read.py's EVENT_SECTIONS "rdp")
SIGNED_IN = {"4624", "21", "25", "4778", "1149"}   # a logon, a session logon or reconnection, network authentication
FAILED = {"4625"}
ATTEMPT = {"131"}                                   # RdpCoreTS: a connection's source address (TCP accepted)
OUTBOUND = {"1024", "1102"}
REC_LIMIT = 10
_GUID = re.compile(r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$", re.I)
_LOCAL = {"", "local", "-", "::", "::1", "localhost", "0.0.0.0"}
_NO_NAME = {"", "-", "unknown", "localhost"}


def _ip(text: str):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return ip.ipv4_mapped or ip if ip.version == 6 else ip


def _norm(value) -> str:
    """An address or name as written: brackets, an IPv6 %zone and a :port dropped, lower case."""
    s = str(value or "").strip().lower()
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    s = s.split("%", 1)[0] if ":" in s else s
    m = re.match(r"^([^:]+):(\d{1,5})$", s)   # name:port or a.b.c.d:port, never an IPv6 address
    return m.group(1) if m else s


def _scope(ip) -> str:
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "shared (CGNAT)"
    if ip.is_private:
        return "private"
    return "public" if ip.is_global else "reserved"


def _name_of(client) -> Optional[str]:
    n = str(client or "").strip()
    return None if n.lower() in _NO_NAME else n


class Nodes:
    """The case's hosts and the addresses and names outside it, as nodes; resolve() maps one address or name, as one
    host recorded it, to a node (the rules in this module's docstring). Shared by the RDP map and lateral.py, so both
    pages name an address the same way. extra_names: more client names seen with addresses ({address: Counter}),
    e.g. 4624's WorkstationName with its IpAddress."""

    def __init__(self, hosts: list[dict], extra_names: Optional[dict[str, Counter]] = None):
        self.names = {h["name"].lower(): h["name"] for h in hosts}
        self.own: dict[str, set] = {}          # address -> case hosts that have it
        for h in hosts:
            addrs = {ip for i in (h.get("network") or {}).get("interfaces", []) for ip in (i.get("ip") or [])}
            addrs |= {r["address"] for r in (h.get("ip_addresses") or {}).get("rows", [])
                      if (r.get("role") or "").startswith("own address")}
            for a in addrs:
                ip = _ip(_norm(a))
                if ip is not None and not ip.is_unspecified:
                    self.own.setdefault(str(ip), set()).add(h["name"])
        # client names seen with each address, by any host (not the recording host's own name)
        self.seen_names: dict[str, Counter] = {}
        for h in hosts:
            for r in (h.get("rdp") or {}).get("events", []):
                name, ip = _name_of(r.get("client")), _ip(_norm(r.get("address")))
                if name and ip is not None and name.lower() != h["name"].lower() and r.get("direction") == "inbound":
                    self.seen_names.setdefault(str(ip), Counter())[name] += 1
        for a, names in (extra_names or {}).items():
            self.seen_names.setdefault(a, Counter()).update(names)
        self.nodes: dict[str, dict] = {}
        for h in hosts:
            self.nodes["host:" + h["name"]] = {"id": "host:" + h["name"], "kind": "host", "label": h["name"],
                                               "addresses": sorted(a for a, hs in self.own.items() if h["name"] in hs),
                                               "names": [], "scope": None, "notes": []}

    def outside(self, key: str, label: str, address: Optional[str] = None, scope: Optional[str] = None) -> str:
        n = self.nodes.setdefault(key, {"id": key, "kind": "outside", "label": label,
                                        "addresses": [address] if address else [], "names": [], "scope": scope,
                                        "notes": []})
        return n["id"]

    def resolve(self, value, recorder: str) -> str:
        """A node id, or "local" / "self"."""
        nodes, names, own = self.nodes, self.names, self.own
        s = _norm(value)
        if s in _LOCAL or s.startswith("127."):
            return "local"
        if _GUID.match(s):
            key = "ids:" + recorder
            n = nodes.setdefault(key, {"id": key, "kind": "ids", "label": "IDs, not server names", "addresses": [],
                                       "names": [], "scope": None,
                                       "notes": ["RDPClient named an ID where a server name would be: a Hyper-V VM's ID "
                                                 "(VMConnect) or a cloud desktop's"]})
            if s not in n["names"]:
                n["names"].append(s)
            return key
        ip = _ip(s)
        if ip is not None:
            a = str(ip)
            if ip.is_loopback or ip.is_unspecified or recorder in own.get(a, ()):
                return "local" if ip.is_loopback or ip.is_unspecified else "self"
            seen = self.seen_names.get(a, Counter())
            in_case = [n for n, _ in seen.most_common() if n.lower() in names]
            if in_case:
                target = names[in_case[0].lower()]
                return "self" if target == recorder else "host:" + target
            owners = sorted(own.get(a, ()))
            if owners and not seen:
                return "host:" + owners[0]
            label = seen.most_common(1)[0][0] if seen else a
            key = self.outside("ip:" + a, label, a, _scope(ip))
            node = nodes[key]
            for n, _ in seen.most_common():
                if n not in node["names"]:
                    node["names"].append(n)
            if owners:
                note = (f"{a} is also {', '.join(owners)}'s address (its network settings), but the client name seen "
                        f"with it is {label}: another network?")
                if note not in node["notes"]:
                    node["notes"].append(note)
            return key
        first = s.split(".", 1)[0]
        if first in names:
            return "self" if names[first] == recorder else "host:" + names[first]
        return self.outside("name:" + s, s)


def rdp_map(hosts: list[dict]) -> dict:
    """{"nodes": [...], "edges": [...], "skipped": {...}} from build_case's hosts (each with rdp, network and
    ip_addresses). An edge is {"from", "to", "parts": {recording host: evidence}}; evidence: events, by_event
    (event ID -> count), signed_in, failed, attempts, outbound, users, first, last, client_history (rows), _rec."""
    graph = Nodes(hosts)
    nodes, resolve = graph.nodes, graph.resolve

    edges: dict[tuple, dict] = {}
    skipped = Counter()

    def part(src: str, dst: str, recorder: str) -> dict:
        e = edges.setdefault((src, dst), {"from": src, "to": dst, "parts": {}})
        return e["parts"].setdefault(recorder, {"events": 0, "by_event": {}, "signed_in": 0, "failed": 0, "attempts": 0,
                                                "outbound": 0, "users": [], "first": None, "last": None,
                                                "client_history": [], "_rec": []})

    def add_user(p: dict, user) -> None:
        u = str(user or "").strip()
        if u and u.lower() not in (x.lower() for x in p["users"]):
            p["users"].append(u)

    def add_time(p: dict, when) -> None:
        if when:
            p["first"] = when if p["first"] is None or when < p["first"] else p["first"]
            p["last"] = when if p["last"] is None or when > p["last"] else p["last"]

    for h in hosts:
        me = "host:" + h["name"]
        rdp = h.get("rdp") or {}
        for r in rdp.get("events", []):
            if r.get("local"):
                skipped["local"] += 1
                continue
            other = resolve(r.get("address"), h["name"])
            if other in ("local", "self"):
                skipped[other] += 1
                continue
            src, dst = (other, me) if r.get("direction") == "inbound" else (me, other)
            p = part(src, dst, h["name"])
            eid = str(r.get("event_id"))
            p["events"] += 1
            p["by_event"][eid] = p["by_event"].get(eid, 0) + 1
            p["signed_in"] += eid in SIGNED_IN
            p["failed"] += eid in FAILED
            p["attempts"] += eid in ATTEMPT
            p["outbound"] += eid in OUTBOUND
            add_user(p, r.get("user"))
            add_time(p, r.get("time"))
            for d in r.get("_rec") or []:
                p["_rec"].append((r.get("time") or "", d))
        for c in rdp.get("client_history", []):
            if not c.get("server"):
                continue
            other = resolve(c["server"], h["name"])
            if other in ("local", "self"):
                skipped[other] += 1
                continue
            p = part(me, other, h["name"])
            add_user(p, c.get("user"))
            p["client_history"].append({"user": c.get("user"), "server": c.get("server"), "source": c.get("source"),
                                        "username_hint": c.get("username_hint"), "key_time": c.get("key_time")})
    for e in edges.values():
        for p in e["parts"].values():
            p["_rec"] = [d for _, d in sorted(p["_rec"], reverse=True)[:REC_LIMIT]]
    used = {e["from"] for e in edges.values()} | {e["to"] for e in edges.values()}
    return {"nodes": [n for k, n in sorted(nodes.items()) if k in used], "edges": sorted(edges.values(), key=lambda e: (e["from"], e["to"])),
            "skipped": dict(skipped)}


__all__ = ["Nodes", "rdp_map"]
