"""Incidents across the case (the summary's "Incidents" page, and the leads run's incidents, which the model explains):
leads on different hosts joined by what ties them, each joined incident scored in code with its reasons, as a
lead is (case_leads.py: no model decides how much it matters).

A lead (a host's alerts close in time, case_leads.py) joins another host's lead when:
- a lateral movement edge (lateral.py) between the two hosts was active in both leads' windows (the time each
  lead's account was read from, case_leads.window, not its first to last alert, which can run on for days; each
  widened by LINK): a network logon, admin share, explicit credentials, a service ticket, RDP, or what a remote session ran.
  An edge's part is a group of like records (an account from an address) with its first and last time: a part
  spanning more than EDGE_SPAN counts only where it starts (an account that logs on every day is no tie, its first
  logon may be);
- both leads name the same account, IP address, service or task, or program written to a user-writable folder
  (case_leads.indicators), within NEAR of each other, and that indicator isn't common: named in leads on more than
  COMMON_HOSTS hosts (or a third of them, whichever is more), it is left out (an administrator's account, the DC's
  address).
Leads scoring below MIN_SCORE (every alert a known pattern) join nothing. A lead whose host was reached in its window
by a strong edge (a remote session that ran something, an admin share, explicit credentials, RDP) from a host or
address that had no lead (one that wasn't imaged) is an incident on its own.

Service tickets and explicit credentials a machine account used are shown with an incident but tie nothing (mostly
ordinary traffic, and a service's stored credentials). Two leads sharing more than INSTALLER_FILES programs, services
and tasks are an installer's run on both (or an agent's update), not a tie by those.

Score: the highest lead's score; each more host with a lead 2 when an edge ties it in, 1 when only what its lead
shares does (at most 6 in all); 2 when a remote session ran something; 1 for an admin share or explicit credentials;
1 when only shared indicators tie the incident. Reasons say each.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional

LINK = timedelta(hours=1)
NEAR = timedelta(hours=24)
EDGE_SPAN = timedelta(days=1)
COMMON_HOSTS = 3
MIN_SCORE = 1
MAX_INCIDENTS = 200
MAX_TIES = 60
STRONG = ("run in a network logon", "admin share", "explicit credentials", "RDP")
INSTALLER_FILES = 3     # two leads sharing more programs, services and tasks than this: an installer's, no tie
_KINDS = {"accounts": "account", "addresses": "address", "services": "service or task", "files": "program"}


def _t(s) -> Optional[datetime]:
    if isinstance(s, datetime):
        return s.replace(tzinfo=None)
    try:
        return datetime.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S")
    except (TypeError, ValueError):
        return None


def _text(t) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(t, datetime) else str(t or "")


def _rules(r: dict) -> list[str]:
    rules = r.get("rules") or []
    return list(rules) if isinstance(rules, dict) else [x[0] for x in rules]


def _label(nodes: dict, node: str) -> str:
    return (nodes.get(node) or {}).get("label") or node.split(":", 1)[-1]


def _host(node: str) -> Optional[str]:
    return node[5:] if node.startswith("host:") else None


class _Union:
    def __init__(self, n: int):
        self.p = list(range(n))

    def find(self, i: int) -> int:
        while self.p[i] != i:
            self.p[i] = self.p[self.p[i]]
            i = self.p[i]
        return i

    def join(self, a: int, b: int) -> None:
        a, b = self.find(a), self.find(b)
        if a != b:
            self.p[max(a, b)] = min(a, b)


def _ties(method: str, accounts: list) -> bool:
    """Whether an edge ties leads: a service ticket doesn't (mostly ordinary user traffic), nor explicit credentials
    a machine account used (a service's stored credentials: "HOST$ as Administrator"); both are still shown."""
    if method == "service ticket":
        return False
    if method == "explicit credentials" and accounts and all(str(a).split(" as ")[0].endswith("$") for a in accounts):
        return False
    return True


def _overlaps(first: datetime, last: datetime, s: datetime, e: datetime) -> bool:
    """An edge part's records fall in the window s-e (widened by LINK): its span, or only its start when it spans
    more than EDGE_SPAN."""
    s, e = s - LINK, e + LINK
    if last - first > EDGE_SPAN:
        return s <= first <= e
    return first <= e and last >= s


def incidents(hosts: list[dict], lmap: Optional[dict]) -> list[dict]:
    """[incident]: {id, score, reasons, start, end, hosts, leads [{key, host, start, end, score, reasons, rules,
    window, indicators}], ties [{a, b (lead keys), by [what tied them]}], edges [{from, to, method, recorder, first, last, count, accounts, details, _rec}], shared [{kind,
    value, hosts}], outside [node labels that reached a host and had no lead]}; highest score first. hosts: the
    summary's host parts ({name, leads: {rows}}); lmap: lateral_map's."""
    leads = []
    for h in hosts:
        for r in (h.get("leads") or {}).get("rows", []):
            # the window the lead's account was read from: a lead's alerts can run on for days (its window doesn't)
            s, e = (_t(x) for x in (r.get("window") or (r.get("start"), r.get("end"))))
            if s is None or e is None or (r.get("score") or 0) < MIN_SCORE:
                continue
            leads.append({"host": h["name"], "row": r, "s": s, "e": e})
    if not leads:
        return []
    by_host: dict[str, list[int]] = {}
    for i, l in enumerate(leads):
        by_host.setdefault(l["host"], []).append(i)
    u = _Union(len(leads))
    nodes = {n["id"]: n for n in (lmap or {}).get("nodes", [])}
    tied_by: dict[tuple, set] = {}      # (i, j) -> {"edge", "indicator"}
    why: dict[tuple, list] = {}          # (i, j) -> what tied them, in words
    attached: dict[int, list[dict]] = {}   # lead -> edges active in its window

    def tie(i: int, j: int, how: str, what: str) -> None:
        u.join(i, j)
        tied_by.setdefault((min(i, j), max(i, j)), set()).add(how)
        w = why.setdefault((min(i, j), max(i, j)), [])
        if what not in w and len(w) < 4:
            w.append(what)

    # edges active in leads' windows
    for edge in (lmap or {}).get("edges", []):
        a, b = _host(edge["from"]), _host(edge["to"])
        for recorder, p in edge["parts"].items():
            first, last = _t(p.get("first")), _t(p.get("last"))
            if first is None:
                continue
            last = last or first
            at_a = [i for i in by_host.get(a, []) if _overlaps(first, last, leads[i]["s"], leads[i]["e"])] if a else []
            at_b = [i for i in by_host.get(b, []) if _overlaps(first, last, leads[i]["s"], leads[i]["e"])] if b else []
            if not (at_a or at_b):
                continue
            row = {"from": edge["from"], "to": edge["to"], "method": edge["method"], "recorder": recorder,
                   "first": p.get("first"), "last": p.get("last"), "count": p.get("count"),
                   "accounts": p.get("accounts") or [], "details": p.get("details") or [], "_rec": p.get("_rec") or []}
            for i in at_a + at_b:
                attached.setdefault(i, []).append(row)
            if not _ties(edge["method"], row["accounts"]):
                continue
            for i in at_a:
                for j in at_b:
                    tie(i, j, "edge", f"{edge['method']} {_label(nodes, edge['from'])} -> {_label(nodes, edge['to'])} "
                                      f"(recorded by {recorder})")
    # shared indicators, uncommon and near in time
    index: dict[tuple, list[int]] = {}
    for i, l in enumerate(leads):
        for kind, values in (l["row"].get("indicators") or {}).items():
            for v in values:
                index.setdefault((kind, v), []).append(i)
    common = max(COMMON_HOSTS, len({h["name"] for h in hosts}) // 3)
    shared_of: dict[tuple, set] = {}     # (i, j) -> {(kind, value)}
    files: dict[tuple, int] = {}
    for key, idx in index.items():
        if key[0] in ("files", "services"):
            for n, i in enumerate(idx):
                for j in idx[n + 1:]:
                    files[(min(i, j), max(i, j))] = files.get((min(i, j), max(i, j)), 0) + 1
    for key, idx in index.items():
        if len({leads[i]["host"] for i in idx}) in (1,) or len({leads[i]["host"] for i in idx}) > common:
            continue
        idx = sorted(idx, key=lambda i: leads[i]["s"])
        for n, i in enumerate(idx):
            for j in idx[n + 1:]:
                if leads[j]["s"] - leads[i]["e"] > NEAR:
                    break
                if key[0] in ("files", "services") and files.get((min(i, j), max(i, j)), 0) > INSTALLER_FILES:
                    continue
                if leads[i]["host"] != leads[j]["host"]:
                    tie(i, j, "indicator", f"{_KINDS.get(key[0], key[0])} {key[1]}")
                    shared_of.setdefault((min(i, j), max(i, j)), set()).add(key)
    groups: dict[int, list[int]] = {}
    for i in range(len(leads)):
        groups.setdefault(u.find(i), []).append(i)
    out = []
    for members in groups.values():
        members.sort(key=lambda i: leads[i]["s"])
        names = list(dict.fromkeys(leads[i]["host"] for i in members))
        edges = {}
        for i in members:
            for r in attached.get(i, []):
                edges[(r["from"], r["to"], r["method"], r["recorder"])] = r
        edge_rows = sorted(edges.values(), key=lambda r: (r["first"] or "", r["from"], r["to"]))
        outside = sorted({nodes.get(n, {}).get("label", n) for r in edge_rows if r["method"] in STRONG
                          for n in (r["from"], r["to"]) if not (_host(n) in names)})
        if len(names) < 2 and not outside:
            continue
        shared: dict[tuple, set] = {}
        hows, by_edge, ties = set(), set(), []
        for (i, j), how in tied_by.items():
            if u.find(i) == u.find(members[0]):
                ties.append({"a": f"{leads[i]['host']}|{_text(leads[i]['row']['start'])}",
                             "b": f"{leads[j]['host']}|{_text(leads[j]['row']['start'])}", "by": why[(i, j)]})
                hows |= how
                if "edge" in how:
                    by_edge |= {leads[i]["host"], leads[j]["host"]}
                for key in shared_of.get((i, j), ()):
                    shared.setdefault(key, set()).update((leads[i]["host"], leads[j]["host"]))
        top = max(members, key=lambda i: leads[i]["row"]["score"])
        score = leads[top]["row"]["score"]
        reasons = [f"highest lead: {leads[top]['row']['score']} on {leads[top]['host']}"]
        if len(names) > 1:
            # a host tied in by an edge: 2; by what its lead shares only: 1
            score += min(6, 2 * max(0, len(by_edge) - 1) + len(set(names) - by_edge) - (0 if by_edge else 1))
            reasons.append(f"leads on {len(names)} hosts" + (f", {len(by_edge)} of them tied by lateral movement"
                                                             if by_edge else ""))
        else:
            reasons.append("reached from " + ", ".join(outside[:3]) + ", with no lead in its window")
        methods = {r["method"] for r in edge_rows}
        if "run in a network logon" in methods:
            score += 2
            reasons.append("a remote session ran something")
        if methods & {"admin share", "explicit credentials"}:
            score += 1
            reasons.append(" and ".join(sorted(methods & {"admin share", "explicit credentials"})))
        if hows == {"indicator"}:
            score += 1
            reasons.append("tied by what they share: " + "; ".join(f"{_KINDS.get(k, k)} {v}" for k, v in sorted(shared))[:120])
        lead_rows = [{"key": f"{leads[i]['host']}|{_text(leads[i]['row']['start'])}", "host": leads[i]["host"],
                      "start": _text(leads[i]["row"]["start"]), "end": _text(leads[i]["row"]["end"]),
                      "score": leads[i]["row"]["score"], "reasons": leads[i]["row"].get("reasons") or [],
                      "rules": _rules(leads[i]["row"])[:5],
                      "window": [_text(t) for t in (leads[i]["row"].get("window") or [])] or None,
                      "indicators": leads[i]["row"].get("indicators") or {}} for i in members]
        out.append({"id": lead_rows[0]["key"], "score": score, "reasons": reasons,
                    "start": lead_rows[0]["start"], "end": max(r["end"] for r in lead_rows), "hosts": names,
                    "leads": lead_rows, "edges": edge_rows, "outside": outside,
                    "ties": sorted(ties, key=lambda t: (t["a"].split("|")[1], t["b"].split("|")[1]))[:MAX_TIES],
                    "shared": [{"kind": k, "value": v, "hosts": sorted(hs)} for (k, v), hs in sorted(shared.items())]})
    out.sort(key=lambda x: (-x["score"], x["start"]))
    return out[:MAX_INCIDENTS]


__all__ = ["incidents"]
