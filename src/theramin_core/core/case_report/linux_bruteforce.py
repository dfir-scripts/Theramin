"""Failed logons followed by a logon from the same address, on a Linux host: what linux.py read, joined here.

Failures by address, from each source that records them: sshd's "Failed ..." lines (the auth logs, or the journal
where they don't reach), btmp, and auditd's failed USER_AUTH (each password tried; USER_LOGIN when a log has no
USER_AUTH). One attempt is written by several of these, so an address's count is the largest source's, never their
sum, and each source's own count is shown. Logons from the same address: sshd's "Accepted ...", wtmp, and auditd's
successful USER_LOGIN, one logon however many sources write it (the same user within LOGON_SECONDS). Logons from
the address before its first failure are shown with it.

An address is listed when it failed FAILS_MIN times or more and logged on at or after its first failure. "Guessed" is
a logon as one of the users it failed as (red); a logon as another user is amber. A logon with a key after failed
passwords is listed too: whoever was guessing had, or put in place, a key.
"""
from __future__ import annotations

from typing import Optional

FAILS_MIN = 5
LOGON_SECONDS = 2
_NO_USER = {None, "", "?", "(unknown)", "(invalid user)"}


def _secs(ts: Optional[str]) -> Optional[float]:
    from datetime import datetime
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _user(v) -> Optional[str]:
    """auditd's "root (0)" -> root; nothing for an unknown account."""
    if v in _NO_USER:
        return None
    return str(v).split(" (", 1)[0]


def failures(h: dict) -> dict:
    """{address: {"sources": {source: count}, "users": set, "first", "last"}}."""
    out: dict = {}

    def add(addr, source, n, user, first, last):
        if not addr or addr in ("?", "-"):
            return
        a = out.setdefault(addr, {"sources": {}, "users": set(), "first": None, "last": None})
        a["sources"][source] = a["sources"].get(source, 0) + (n or 0)
        if _user(user):
            a["users"].add(_user(user))
        a["first"] = min(x for x in (a["first"], first) if x) if (a["first"] or first) else None
        a["last"] = max(x for x in (a["last"], last) if x) if (a["last"] or last) else None

    for r in h.get("ssh_failed") or []:
        add(r.get("from"), "sshd", r.get("count"), r.get("user"), r.get("first"), r.get("last"))
    for r in h.get("failed_logins") or []:
        add(r.get("from"), "btmp", r.get("count"), r.get("user"), r.get("first"), r.get("last"))
    # auditd: an address's failed USER_AUTH (each password tried), else its failed USER_LOGIN (a scanner that never
    # got as far as a password); USER_ERR and USER_ACCT give users and times only
    audit = (h.get("audit") or {}).get("auth_failed") or []
    by_type: dict = {}
    for r in audit:
        if r.get("from"):
            by_type.setdefault(r["from"], {}).setdefault(r.get("type"), 0)
            by_type[r["from"]][r.get("type")] += r.get("count") or 0
    for r in audit:
        counts = by_type.get(r.get("from")) or {}
        kind = "USER_AUTH" if counts.get("USER_AUTH") else "USER_LOGIN"
        add(r.get("from"), "auditd", r.get("count") if r.get("type") == kind else 0, r.get("account"), r.get("first"),
            r.get("last"))
    return out


def logons(h: dict) -> dict:
    """{address: [{"time", "user", "method", "sources", "_doc"}]}, oldest first, one per logon."""
    raw = []
    for r in h.get("ssh_accepted") or []:
        raw.append((r.get("from"), r.get("time"), _user(r.get("user")), r.get("method"), "sshd", r.get("_doc")))
    for r in h.get("logins") or []:
        if r.get("kind") == "login (wtmp)" and r.get("address"):
            raw.append((r.get("address"), r.get("time"), _user(r.get("user")), None, "wtmp", r.get("_doc")))
    for r in (h.get("audit") or {}).get("logins") or []:
        if r.get("event") == "login" and r.get("result") == "success":
            raw.append((r.get("from"), r.get("time"), _user(r.get("account")), None, "auditd", r.get("_doc")))
    out: dict = {}
    for addr, when, user, method, source, doc in sorted((x for x in raw if x[0] and x[1]), key=lambda x: (x[0], x[1])):
        lst = out.setdefault(addr, [])
        t = _secs(when)
        same = next((x for x in reversed(lst) if x["user"] == user and t is not None
                     and abs(t - (_secs(x["time"]) or 0)) <= LOGON_SECONDS), None)
        if same:
            same["sources"] = sorted(set(same["sources"]) | {source})
            same["method"] = same["method"] or method
            continue
        lst.append({"time": when, "user": user, "method": method, "sources": [source], "_doc": doc})
    return out


def logon_after_failures(h: dict) -> list:
    """One row per address that failed FAILS_MIN times or more and then logged on (see the module's docstring)."""
    fails, ons = failures(h), logons(h)
    rows = []
    for addr, f in fails.items():
        n = max(f["sources"].values() or [0])
        if n < FAILS_MIN or not f["first"]:
            continue
        after = [x for x in ons.get(addr, []) if x["time"] >= f["first"]]
        if not after:
            continue
        first = after[0]
        # logons from the address before its failures began: whoever guessed may already have had an account
        before = [x for x in ons.get(addr, []) if x["time"] < f["first"]]
        guessed = sorted({x["user"] for x in after if x["user"] in f["users"]})
        gap = round(((_secs(first["time"]) or 0) - (_secs(f["first"]) or 0)) / 60, 1)
        rows.append({"address": addr, "failures": n, "sources": dict(sorted(f["sources"].items())),
                     "users_tried": sorted(f["users"]), "first_failure": f["first"], "last_failure": f["last"],
                     "logon": first["time"], "logon_user": first["user"], "method": first["method"],
                     "logon_sources": first["sources"], "logons": len(after),
                     "logon_users": sorted({x["user"] for x in after if x["user"]}),
                     "methods": sorted({x["method"] for x in after if x["method"]}), "guessed": guessed,
                     "earlier_logons": [{k: x[k] for k in ("time", "user", "method", "_doc")} for x in before],
                     "minutes_after_first_failure": gap,
                     "failures_went_on": bool(f["last"] and f["last"] > first["time"]), "level": "bad" if guessed else "warn", "_doc": first["_doc"]})
    rows.sort(key=lambda r: (r["level"] != "bad", -r["failures"], r["address"]))
    return rows


__all__ = ["FAILS_MIN", "failures", "logon_after_failures", "logons"]
