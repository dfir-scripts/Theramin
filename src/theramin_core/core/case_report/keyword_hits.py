"""The Keyword hits page: keyword lists (keywords.py) run against each host's records when the summary is built.

Which lists: the case's IOC list (case_iocs.txt in the case folder, the one-case server's place, and the case
service's state folder for it, /var/lib/theramin-cases/state/<case>/), then the stock lists; th_postprocess.py
--keyword-list adds saved lists, --no-keywords turns it off.

Matching is the record search's and the Keyword lists page's: a term is a case-insensitive substring of
concat_ws(' ', message, source_path, data) -- ClickHouse's Body, built the same way -- and file listings ($MFT, USN,
the key timeline, CLSID) are left out. DuckDB has no Hyperscan: one RE2 alternation of every term finds the records
naming any of them (8.4 s for 302 terms over sample-case's 4.2M records), then each of those is checked for every term.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

from theramin_core.core import keywords as kw

SAMPLES = 10          # newest records kept per term and host
MESSAGE_CHARS = 240
CONTEXT_BEFORE, CONTEXT_AFTER = 80, 120   # the record's text around the term, shown with each sample
TERM_LIMIT = 400      # terms with hits kept per host
SERVICE_STATE = None   # tests set it; else resources.cases_state(): THERAMIN_CASES_STATE, the shared state, /var/lib


def _service_state() -> Path:
    if SERVICE_STATE is not None:
        return Path(SERVICE_STATE)
    from theramin_core.core.resources import cases_state
    return cases_state()

_BODY = "concat_ws(' ', message, source_path, cast(data as varchar))"


def case_lists(case_dir: Path, extra: Optional[list[str]] = None) -> list[dict]:
    """[{id, title, scope, terms}] to run for this case: its IOC list (both places, merged), the stock lists, and the
    saved lists named in extra ("saved:<name>" or a bare name). A list that can't be read is left out."""
    out = []
    ioc_terms: list[str] = []
    for folder in (case_dir, _service_state() / case_dir.name):
        try:
            text = (folder / kw.CASE_FILE).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        ioc_terms += kw.parse(text)[0]
    if ioc_terms:
        out.append({"id": kw.CASE_ID, "title": "This case's IOCs", "scope": "case",
                    "terms": list(dict.fromkeys(ioc_terms))})
    for entry in kw.lists():
        if entry["stock"]:
            out.append({"id": entry["id"], "title": entry["title"], "scope": "stock",
                        "terms": kw.parse(kw.load(entry["id"]))[0]})
    for name in extra or []:
        list_id = name if ":" in name else f"saved:{name}"
        try:
            text = kw.load(list_id)
        except kw.KeywordError:
            continue
        h = kw.header(text)
        out.append({"id": list_id, "title": h.get("title") or list_id.partition(":")[2], "scope": "saved",
                    "terms": kw.parse(text)[0]})
    return out


def read_hits(con, lists: list[dict], fallback: str = "") -> dict:
    """{computer: {term (lower): {"term", "records", "types": {type: n}, "first", "last", "samples": [...]}}} for every
    term of every list, from one DuckDB connection; records with no computer_name under fallback (the database's
    folder, as the rest of the summary files them)."""
    first: dict[str, str] = {}
    for lst in lists:
        for t in lst["terms"]:
            first.setdefault(t.lower(), t)  # each term once, ignoring case (its first spelling)
    terms = list(first.values())
    if not terms:
        return {}
    lower = [t.lower() for t in terms]
    pattern = "(?i)(" + "|".join(re.escape(t) for t in terms) + ")"
    rows = con.execute(
        f"select doc_id, coalesce(computer_name, ?), timestamp_utc, artifact_type, left(message, {MESSAGE_CHARS}), "
        f"{_BODY} from records where coalesce(artifact_type, '') not in (select unnest(?)) and "
        f"regexp_matches({_BODY}, ?) order by timestamp_utc desc nulls last, doc_id",
        [fallback, list(kw.FILE_LISTING_TYPES), pattern]).fetchall()
    out: dict = {}
    for doc_id, comp, ts, atype, message, body in rows:
        b = (body or "").lower()
        for i, term in enumerate(lower):
            pos = b.find(term)
            if pos < 0:
                continue
            hit = out.setdefault(comp, {}).setdefault(term, {"term": terms[i], "records": 0, "types": {},
                                                             "first": None, "last": None, "samples": []})
            hit["records"] += 1
            hit["types"][atype] = hit["types"].get(atype, 0) + 1
            t = ts.strftime("%Y-%m-%dT%H:%M:%SZ") if ts is not None else None
            if t:
                hit["first"] = t if hit["first"] is None or t < hit["first"] else hit["first"]
                hit["last"] = t if hit["last"] is None or t > hit["last"] else hit["last"]
            if len(hit["samples"]) < SAMPLES:  # rows come newest first
                start, end = max(0, pos - CONTEXT_BEFORE), pos + len(term) + CONTEXT_AFTER
                context = ("…" if start else "") + body[start:end] + ("…" if end < len(body) else "")
                hit["samples"].append({"time": t, "type": atype, "message": message, "context": context, "doc_id": doc_id})
    return out


def keyword_section(hits: dict, lists: list[dict]) -> dict:
    """A host's page data: {"lists": [{id, title, scope, terms, found: [term rows, most records first]}], "summary"}."""
    out_lists, kept = [], 0
    for lst in lists:
        found = []
        for term in lst["terms"]:
            h = hits.get(term.lower())
            if h and kept < TERM_LIMIT:
                kept += 1
                found.append({"term": term, "records": h["records"], "first": h["first"], "last": h["last"],
                              "types": sorted(h["types"].items(), key=lambda x: (-x[1], x[0])),
                              "samples": h["samples"]})
        found.sort(key=lambda x: (-x["records"], x["term"].lower()))
        out_lists.append({"id": lst["id"], "title": lst["title"], "scope": lst["scope"], "terms": len(lst["terms"]),
                          "found": found})
    ioc = next((x for x in out_lists if x["scope"] == "case"), None)
    return {"lists": out_lists, "summary": {
        "lists": len(out_lists), "terms_found": sum(len(x["found"]) for x in out_lists),
        "ioc_terms": ioc["terms"] if ioc else None, "ioc_found": len(ioc["found"]) if ioc else None,
        "top": [(x["title"], len(x["found"])) for x in out_lists if x["found"]]}}


__all__ = ["SAMPLES", "case_lists", "keyword_section", "read_hits"]
