"""The IP addresses page: the ip_addresses saved query (reference/queries/ip_addresses.sql), run on each DuckDB file
when the summary is built -- the same rows the Ask panel and th_case_mcp.py --query ip_addresses give.

Every IPv4 and IPv6 address the event logs' fields name, per host: version, scope, role on the host (IPv4, from the
registry's TCP/IP settings), events, first and last time, logs, event IDs, fields, notes (version numbers and the
like that look like addresses; Teredo/6to4/NAT64's carried IPv4), the first value as written and its record.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

QUERY = Path(__file__).resolve().parent.parent / "reference" / "queries" / "ip_addresses.sql"
ROW_LIMIT = 3000      # per host, in the query's order (public first, noted last)
VALUE_CHARS = 300


def _sql() -> str:
    from theramin_core.core.saved_query_text import parse_saved_query
    return parse_saved_query(QUERY.read_text(encoding="utf-8"), "ip_addresses")["sql"]


def _iso(v):
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%dT%H:%M:%SZ")
    return v


def read_ip_addresses(con, fallback: str = "") -> dict:
    """{computer: [rows]} from one DuckDB connection (records with no computer_name: fallback)."""
    cur = con.execute(_sql(), {"host": None, "start": None, "end": None, "text": None})
    cols = [d[0] for d in cur.description]
    out: dict = {}
    for row in cur.fetchall():
        r = dict(zip(cols, row))
        host = r.pop("host") or fallback
        rows = out.setdefault(host, [])
        if len(rows) >= ROW_LIMIT:
            continue
        r["first"], r["last"] = _iso(r["first"]), _iso(r["last"])
        r["first_value"] = (r.get("first_value") or "")[:VALUE_CHARS]
        for k in ("logs", "event_ids", "fields"):
            r[k] = list(r.get(k) or [])
        rows.append(r)
    return out


def ip_addresses_section(rows: list) -> dict:
    """A host's page data: the rows, and counts for the Overview."""
    real = [r for r in rows if r["events_without_note"]]
    by_scope: dict = {}
    for r in real:
        by_scope[r["scope"]] = by_scope.get(r["scope"], 0) + 1
    return {"rows": rows, "summary": {
        "addresses": len(real), "noted": len(rows) - len(real), "public": by_scope.get("public", 0),
        "ipv6": sum(1 for r in real if r["version"] == 6), "by_scope": by_scope,
        "own": sorted(r["address"] for r in real if r.get("role") and "own address" in r["role"])}}


__all__ = ["ROW_LIMIT", "ip_addresses_section", "read_ip_addresses"]
