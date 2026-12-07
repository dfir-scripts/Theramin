#!/usr/bin/env python3
"""
case_playbook.py
================
Ask AI over every host of a case, one question at a time, the answers kept for the case server's Playbook page.
Installed as th_case_playbook.py (`theramin playbook` and menu l run it):

    th_case_playbook.py CASE [--min-score N] [--hosts A,B] [--llm-profile NAME] [--again] [--allow-off-machine]
    th_case_playbook.py CASE --playbook FILE [--hosts A,B] ...

Leads (the default): each host's alerts close in time are leads (case_leads.py), each scored from its records (alert
level, public addresses, programs written to user folders, services run from them or through a shell, known
patterns) and, highest first, explained by the model from the lead's window (the lead_window tool): what happened,
in order and cited, the indicators and the open questions; no verdict, which on a 9B model changed from run to run.
Results: leads.json and leads.md in the case's state folder. --leads, which chose this before it was the default,
is still accepted.

--playbook FILE asks your own narrow questions of each host instead, one conversation per host and question. A small
local model answers a narrow question well when a saved query does the counting and the question names it. The
stock triage questions this once shipped with were taken out (2026-11-25): their answers repeated what the summary's
alerts and saved queries already show. The file (TOML):

    name = "mine"
    about = "What it is for"
    [[question]]
    id = "rdp-external"                    # its column in the table
    title = "RDP from outside"             # short, for the table
    ask = "Did anyone log on to {host} over Remote Desktop from outside the local network? ..."   # {host}: the host
    start = "rdp_activity"                 # optional: the saved query to start from (named in the question)

Its results: <the case's state folder>/playbook-<name>.json (each host and question: the answer, the records cited
and whether each is in the case, the tools called, seconds, tokens, any error), written after every answer, so a run
stopped part way goes on where it stopped (--again asks everything again); and playbook-<name>.md beside it, the
table and the answers for reading. The state folder is the case server's for the case (THERAMIN_CASES_STATE, the
shared state, or /var/lib/theramin-cases/state/<case>); the LLM settings are the case server's too
(/var/lib/theramin-cases/llm.toml) unless THERAMIN_LLM_CONFIG says otherwise.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

SERVER_LLM = Path("/var/lib/theramin-cases/llm.toml")
SERVER_KEYS = Path("/var/lib/theramin-cases/llm_keys.env")
# Each answer starts with one of these (question_text asks for it): the cell's outcome comes from it, not from
# guessing at the answer's words ("no domain suffix" isn't "nothing found"). A first try on a 9B model: an answer
# that found the RDP logons from a public address was taken for "nothing" by such a guess.
FOUND, NOTHING_FOUND = "FOUND", "NOTHING FOUND"
# "FOUND none." (a 9B model mixing the two) is nothing found too
_VERDICT = re.compile(r"^\W*(NOTHING FOUND|FOUND\W+(?:none|nothing|no)\b|FOUND)\b", re.I)


class PlaybookError(ValueError):
    pass


def load(path: Path) -> dict:
    """The playbook, checked: a name, questions each with an id (unique), a title and an ask that names {host}."""
    try:
        pb = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PlaybookError(f"{path}: {exc}") from None
    if not re.fullmatch(r"[A-Za-z0-9_-]+", str(pb.get("name") or "")):
        raise PlaybookError(f"{path}: name: letters, digits, _ and - (it names the results file)")
    seen = set()
    for q in pb.get("question") or []:
        qid = str(q.get("id") or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]+", qid) or qid in seen:
            raise PlaybookError(f"{path}: question id {qid!r}: letters, digits, _ and -, each once")
        seen.add(qid)
        if "{host}" not in str(q.get("ask") or ""):
            raise PlaybookError(f"{path}: question {qid}: its ask must name {{host}}")
        q.setdefault("title", qid)
    if not seen:
        raise PlaybookError(f"{path}: no [[question]]")
    return pb


def question_text(q: dict, host: str) -> str:
    """The question as asked: {host} filled in, and the saved query to start from named, which a small model
    otherwise often doesn't find."""
    text = q["ask"].replace("{host}", host)
    if q.get("start"):
        # a 9B model given an empty result went on searching other tools and stopped without an answer
        text += (f" Start with the saved query {q['start']} for {host}; if it returns no rows, answer {NOTHING_FOUND}"
                 " without searching further.")
    # a small model shortens record IDs (f4936f84b80f...), which then can't be checked or opened
    return (text + f" Begin your answer with {FOUND} or {NOTHING_FOUND}. Cite each record by its full 40-character ID,"
            " in square brackets.")


def state_folder(case: Path) -> Path:
    from theramin_core.core import resources
    return resources.cases_state() / case.resolve().name


def results_path(state: Path, pb: dict) -> Path:
    return state / f"playbook-{pb['name']}.json"


def read_results(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(path: Path, text: str) -> None:
    """Written whole (.new and renamed), owned like its folder (the case server's user reads it)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".new")
    tmp.write_text(text, encoding="utf-8")
    try:
        st = path.parent.stat()
        os.chown(tmp, st.st_uid, st.st_gid)
    except OSError:
        pass
    os.replace(tmp, path)


def outcome(entry: dict) -> str:
    """One word for the table: error (no answer), nothing (it says NOTHING FOUND), unchecked (it cites an ID that
    isn't a record), cited (found, with records that are in the case), or uncited (found, nothing cited to check)."""
    if entry.get("error") or (entry.get("answer") or "").startswith("(The model stopped without an answer"):
        return "error"
    m = _VERDICT.match(entry.get("answer") or "")
    cited = entry.get("citations") or {}
    if m and not cited and (m.group(1).upper() == NOTHING_FOUND or m.group(1).upper() != FOUND):
        return "nothing"
    if any(v is None for v in cited.values()):
        return "unchecked"
    return "cited" if cited else "uncited"


def _tools(turn: dict) -> list[str]:
    out = []
    for e in turn.get("events") or []:
        if e.get("type") == "tool":
            name = e.get("name") or ""
            if name == "saved_query":
                name += ":" + str((e.get("arguments") or {}).get("name") or "")
            out.append(name)
    return out


def ask_one(asker: Any, q: dict, host: str) -> dict:
    """One host and question, in a conversation of its own: the entry kept in the results."""
    t = time.monotonic()
    entry: dict[str, Any] = {"host": host, "question": q["id"], "asked": question_text(q, host),
                             "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    try:
        r = asker.ask(entry["asked"], host=host, wait=True)
        turn = asker.turn(r["conversation"], r["turn"])
        entry.update(answer=turn.get("answer") or "", citations=turn.get("citations") or {},
                     tools=_tools(turn), usage=turn.get("usage"), error=turn.get("error"))
    except Exception as exc:  # noqa: BLE001 -- the model or its server: kept as this cell's error, the run goes on
        entry.update(answer="", citations={}, tools=[], usage=None, error=f"{type(exc).__name__}: {exc}")
    entry["seconds"] = round(time.monotonic() - t, 1)
    entry["outcome"] = outcome(entry)
    return entry


def markdown(pb: dict, data: dict) -> str:
    """The table (host by question, each cell its outcome) and every answer with its cited records."""
    qs = pb["question"]
    hosts = sorted({e["host"] for e in data.get("answers", {}).values()})
    lines = [f"# Playbook {pb['name']}: {data.get('case', '')}", "",
             f"Model: {data.get('model', '?')}. Started {data.get('started', '?')}, last answer {data.get('updated', '?')}. "
             "Each answer is a lead: open its cited records before you rely on it.", "",
             "| Host | " + " | ".join(q["title"] for q in qs) + " |", "|---|" + "---|" * len(qs)]
    for h in hosts:
        cells = [data["answers"].get(f"{h}|{q['id']}", {}).get("outcome", "-") for q in qs]
        lines.append(f"| {h} | " + " | ".join(cells) + " |")
    lines += ["", "cited: found, with records that are in the case · nothing: found nothing · uncited: found, no record "
              "cited (check it) · unchecked: cites an ID that isn't a record · error: no answer", ""]
    for h in hosts:
        lines += [f"## {h}", ""]
        for q in qs:
            e = data["answers"].get(f"{h}|{q['id']}")
            if not e:
                continue
            lines += [f"### {q['title']} ({e['outcome']}, {e['seconds']} s)", "", f"> {e['asked']}", ""]
            lines += [e["error"]] if e.get("error") else [(e.get("answer") or "").strip() or "(no answer)"]
            cited = e.get("citations") or {}
            if cited:
                lines += ["", "Records cited: " + ", ".join(f"`{i}`" + ("" if v else " (not in the case)")
                                                            for i, v in cited.items())]
            lines.append("")
    return "\n".join(lines) + "\n"


def run(asker: Any, case: Path, hosts: list[str], pb: dict, path: Path, again: bool = False,
        model: str = "", out=sys.stderr, stop: Any = None) -> dict:
    """stop: a threading.Event; set, the run ends after the question being answered (the case server's Stop)."""
    data = {} if again else read_results(path)
    data.setdefault("answers", {})
    data["hosts"], data["questions"] = list(hosts), [q["id"] for q in pb["question"]]   # what this run covers
    data.update(case=case.resolve().name, playbook=pb["name"], model=model,
                started=data.get("started") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    data["updated"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _write(path, json.dumps(data, indent=1, ensure_ascii=False))   # at once: what it covers, for a page showing progress
    todo = [(h, q) for h in hosts for q in pb["question"] if f"{h}|{q['id']}" not in data["answers"]]
    done = len(hosts) * len(pb["question"]) - len(todo)
    print(f"th_case_playbook.py: {len(hosts)} host(s) x {len(pb['question'])} question(s) with {model}"
          + (f"; {done} already answered (--again asks them again)" if done else ""), file=out, flush=True)
    for n, (h, q) in enumerate(todo, 1):
        if stop is not None and stop.is_set():
            print(f"th_case_playbook.py: stopped, {n - 1} of {len(todo)} asked", file=out, flush=True)
            break
        e = ask_one(asker, q, h)
        data["answers"][f"{h}|{q['id']}"] = e
        data["updated"] = e["at"]
        _write(path, json.dumps(data, indent=1, ensure_ascii=False))
        _write(path.with_suffix(".md"), markdown(pb, data))
        cited = e.get("citations") or {}
        print(f"[{n}/{len(todo)}] {h} {q['id']}: {e['outcome']} ({e['seconds']} s"
              + (f", {len(cited)} record(s) cited" if cited else "") + ")"
              + (f" -- {e['error']}" if e.get("error") else ""), file=out, flush=True)
    return data


# ---- leads: the alerts close in time on each host, each explained from its window (case_leads.py) ----

# A lead's question gets these tools only, and LEAD_STEPS rounds of calls before it must answer: asked to stop after
# two, a 9B model went on searching until its context was full (5 of 6 leads on one host had no answer).
LEAD_TOOLS, LEAD_STEPS = ("lead_window", "get_records", "search"), 4
# an incident's question: its leads' accounts within INCIDENT_CHARS (about 4,000 tokens), at most INCIDENT_EDGES edges
INCIDENT_CHARS, INCIDENT_EDGES = 12000, 25
# The leads explained by default: a high or critical alert, or a medium one with something concrete (a public
# address, a program in a user folder, a service through a shell). Below it, a lone medium alert or reference event:
# on a real case, 39 of 58 leads, the lab's own setup; explaining them took 30 of 40 minutes. Every lead is listed.
MIN_SCORE = 3
LEAD_SECTIONS = ("WHAT HAPPENED", "INDICATORS", "OPEN QUESTIONS")


def lead_asker(paths: list, provider: Any, log: Optional[Path] = None, query_dirs: Optional[list] = None) -> Any:
    """An Ask AI for leads: a copy of the provider (the Ask page's keeps every tool) given LEAD_TOOLS only, and
    LEAD_STEPS rounds of tool calls per lead."""
    import copy
    from theramin_core.core import case_ask
    from theramin_core.core.case_mcp import tool_specs
    provider = copy.copy(provider)
    asker = case_ask.Asker(paths, provider, max_steps=LEAD_STEPS, log=log, query_dirs=query_dirs)
    provider.use_tools([spec for spec in tool_specs(asker.case) if spec[0] in LEAD_TOOLS])
    return asker


def lead_key(lead: dict) -> str:
    return f"{lead['host']}|{lead['start'].strftime('%Y-%m-%dT%H:%M:%SZ')}"


def lead_question(lead: dict) -> str:
    """What the model is asked of a lead: what happened, in order, cited; no verdict (the score is worked out from
    the records: on a 9B model the same lead's verdict changed from run to run, and followed the alerts' names)."""
    from theramin_core.core.case_leads import _iso
    s, e = lead["window"]
    rules = "; ".join(f"{r} (x{n})" for r, n in sorted(lead["rules"].items(), key=lambda kv: -kv[1]))
    return (
        f"Explain this lead on {lead['host']}: alerts between {_iso(lead['start'])} and {_iso(lead['end'])}: {rules}.\n"
        f"Step 1: call lead_window with host={lead['host']}, start={_iso(s)}, end={_iso(e)}. It lists what happened "
        "in that window, reduced: alerts with their fields, service, task and account events, programs run, "
        "executable and archive files written, browser history, files and folders opened. Each line ends with a "
        "record's doc_id; (known: ...) marks a common pattern, usually benign: say so when you name one.\n"
        "Step 2 (optional): follow up something the window names (a file, an IP address, an account, a service) "
        "with search or get_records, e.g. where a file came from or whether an address shows up earlier.\n"
        "Then answer in exactly this form, with no verdict:\n"
        "WHAT HAPPENED: the events in time order, one line each: time (UTC), what happened, [doc_id]. Connect them: "
        "say how one step led to the next (a logon, then a download, then a service for the downloaded file). Leave "
        "out routine Windows activity.\n"
        "INDICATORS: accounts, IP addresses, host names, file paths, service and task names, URLs.\n"
        "OPEN QUESTIONS: what these records don't settle, and what to look at next (other hosts, other times).\n"
        f"Cite records by their full 40-character doc_id in square brackets, copied exactly from the tool results.")


def lead_outcome(entry: dict) -> str:
    """error (no answer), unchecked (cites an ID that isn't a record), cited, or uncited."""
    if entry.get("error") or (entry.get("answer") or "").startswith("(The model stopped without an answer"):
        return "error"
    cited = entry.get("citations") or {}
    if any(v is None for v in cited.values()):
        return "unchecked"
    return "cited" if cited else "uncited"


def leads_markdown(data: dict) -> str:
    """Highest score first: each lead's score and reasons, its alerts, and the model's account of it."""
    leads = sorted(data.get("leads", {}).values(), key=lambda e: (-e["score"], e["host"], e["start"]))
    lines = [f"# Leads: {data.get('case', '')}", "",
             f"Model: {data.get('model', '?')}. Started {data.get('started', '?')}, last answer "
             f"{data.get('updated', '?')}. The score is worked out from each lead's records (alert level, public "
             "addresses, programs written to user folders, services run from them or through a shell; less when "
             "every alert matches a known pattern), not by the model. Each account is a lead: open its cited records "
             "before you rely on it.", "",
             "| Score | Host | Time (UTC) | Alerts | Why | Answer |", "|---|---|---|---|---|---|"]
    for e in leads:
        lines.append(f"| {e['score']} | {e['host']} | {e['start'][:16].replace('T', ' ')} | "
                     + "; ".join(e["rules"])[:90].replace("|", "/") + " | " + "; ".join(e["reasons"])[:120].replace("|", "/")
                     + f" | {e.get('outcome', 'not asked')} |")
    lines.append("")
    for e in leads:
        lines += [f"## {e['host']} {e['start'][:19].replace('T', ' ')} (score {e['score']})", "",
                  "Alerts: " + "; ".join(f"{r} x{n}" for r, n in e["rules"].items()), "",
                  "Why this score: " + ("; ".join(e["reasons"]) or "-"), ""]
        if "answer" in e:
            lines += [e["error"]] if e.get("error") else [(e.get("answer") or "").strip() or "(no answer)"]
            cited = e.get("citations") or {}
            if cited:
                lines += ["", "Records cited: " + ", ".join(f"`{i}`" + ("" if v else " (not in the case)")
                                                            for i, v in cited.items())]
        else:
            lines.append("(Not asked: below --min-score.)")
        lines.append("")
    incidents = sorted((data.get("incidents") or {}).values(), key=lambda e: (-e["score"], e["start"]))
    if incidents:
        lines += ["# Incidents across hosts", "",
                  "Leads on different hosts joined by lateral movement between them in the leads' windows, or by an "
                  "account, address, service or program both name; scored in code, not by the model.", ""]
    for e in incidents:
        lines += [f"## {', '.join(e['hosts'])} {e['start'][:19].replace('T', ' ')} (score {e['score']})", "",
                  "Why this score: " + ("; ".join(e["reasons"]) or "-"), "",
                  "Leads: " + "; ".join(f"{l['host']} {l['start'][:16].replace('T', ' ')} (score {l['score']})"
                                        for l in e["leads"]), ""]
        if e.get("outside"):
            lines += ["Reached from: " + ", ".join(e["outside"]), ""]
        if "answer" in e:
            lines += [e["error"]] if e.get("error") else [(e.get("answer") or "").strip() or "(no answer)"]
            cited = e.get("citations") or {}
            if cited:
                lines += ["", "Records cited: " + ", ".join(f"`{i}`" + ("" if v else " (not in the case)")
                                                            for i, v in cited.items())]
        else:
            lines.append("(Not asked: below --min-score, or the run stopped first.)")
        lines.append("")
    return "\n".join(lines) + "\n"


def scored_leads(case: Any, hosts: list[str], out=sys.stderr, parts: Optional[dict] = None) -> list[dict]:
    """The hosts' leads: as the case summary scored and kept them (post-processing, no model) when that is current,
    else scored now (a host processed before the summary had leads, or after an update of the scoring). parts: given
    a dict, each kept host's part of the summary goes in it (its lateral movement rows, for the incidents)."""
    from theramin_core.core import case_leads
    from theramin_core.core.case_report import summary_cache
    leads, kept_hosts, fresh = [], [], []
    for db, names in case.databases(None):
        kept_parts = summary_cache.kept_hosts(db) or {}
        kept = {c: h["leads"]["rows"] for c, h in kept_parts.items() if isinstance(h.get("leads"), dict)}
        for h in names:
            if h not in hosts:
                continue
            if h in kept:
                leads += case_leads.from_summary(h, kept[h])
                kept_hosts.append(h)
                if parts is not None:
                    parts[h] = kept_parts[h]
            else:
                leads += case_leads.ranked(case, h)
                fresh.append(h)
    print("th_case_playbook.py: leads " + "; ".join(x for x in (
        f"as the case summary scored them for {', '.join(kept_hosts)}" if kept_hosts else "",
        f"scored now for {', '.join(fresh)} (no current summary: option 6 keeps them)" if fresh else "") if x),
        file=out, flush=True)
    return leads


def run_leads(asker: Any, case: Path, hosts: list[str], path: Path, again: bool = False, model: str = "",
              min_score: int = MIN_SCORE, out=sys.stderr, stop: Any = None, leads: Optional[list] = None,
              parts: Optional[dict] = None) -> dict:
    """Every lead of the hosts, scored; those at min_score or more asked of the model, highest first, one
    conversation each, the results written after each answer (a stopped run goes on where it stopped). Then the
    incidents (leads on several hosts joined, case_report/incidents.py), those at min_score or more explained from
    their leads' accounts, the same way."""
    from theramin_core.core import case_leads
    if leads is None:
        parts = {} if parts is None else parts
        leads = scored_leads(asker.case, hosts, out, parts)
    leads = sorted(leads, key=lambda l: (-l["score"], l["host"], l["start"]))
    data = {} if again else read_results(path)
    data.setdefault("leads", {})
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    data.update(case=case.resolve().name, model=model, hosts=list(hosts), min_score=min_score,
                started=data.get("started") or now, updated=now)
    for lead in leads:
        k = lead_key(lead)
        e = data["leads"].setdefault(k, {})
        e.update(host=lead["host"], start=case_leads._iso(lead["start"]), end=case_leads._iso(lead["end"]),
                 window=[case_leads._iso(t) for t in lead["window"]], rules=lead["rules"], levels=lead["levels"],
                 score=lead["score"], reasons=lead["reasons"])
    _write(path, json.dumps(data, indent=1, ensure_ascii=False))
    _write(path.with_suffix(".md"), leads_markdown(data))
    todo = [l for l in leads if l["score"] >= min_score and "answer" not in data["leads"][lead_key(l)]]
    print(f"th_case_playbook.py: {len(leads)} lead(s) on {len(hosts)} host(s), {len(todo)} to ask (score "
          f"{min_score} or more) with {model}", file=out, flush=True)
    for n, lead in enumerate(todo, 1):
        if stop is not None and stop.is_set():
            print(f"th_case_playbook.py: stopped, {n - 1} of {len(todo)} asked", file=out, flush=True)
            break
        e = data["leads"][lead_key(lead)]
        t = time.monotonic()
        e.update(asked=lead_question(lead), at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        try:
            r = asker.ask(e["asked"], host=lead["host"], wait=True)
            turn = asker.turn(r["conversation"], r["turn"])
            e.update(answer=turn.get("answer") or "", citations=turn.get("citations") or {},
                     tools=_tools(turn), usage=turn.get("usage"), error=turn.get("error"))
        except Exception as exc:  # noqa: BLE001 -- the model or its server: kept as this lead's error
            e.update(answer="", citations={}, tools=[], usage=None, error=f"{type(exc).__name__}: {exc}")
        e["seconds"] = round(time.monotonic() - t, 1)
        e["outcome"] = lead_outcome(e)
        data["updated"] = e["at"]
        _write(path, json.dumps(data, indent=1, ensure_ascii=False))
        _write(path.with_suffix(".md"), leads_markdown(data))
        print(f"[{n}/{len(todo)}] {lead['host']} {e['start']} score {lead['score']}: {e['outcome']} ({e['seconds']} s)"
              + (f" -- {e['error']}" if e.get("error") else ""), file=out, flush=True)
    else:
        run_incidents(asker, data, leads, parts or {}, path, again=again, min_score=min_score, out=out, stop=stop)
    return data


def case_incidents(leads: list[dict], parts: dict) -> list[dict]:
    """The incidents of these leads: joined by the lateral movement edges of the hosts whose summary part is kept
    (parts), and by what the leads share."""
    from theramin_core.core.case_leads import _iso
    from theramin_core.core.case_report.incidents import incidents
    from theramin_core.core.case_report.lateral import lateral_map
    rows: dict[str, list] = {}
    for l in leads:
        rows.setdefault(l["host"], []).append({**l, "start": _iso(l["start"]), "end": _iso(l["end"])})
    hosts = [{**{k: parts.get(h, {}).get(k) for k in ("lateral", "rdp", "network", "ip_addresses")},
              "name": h, "leads": {"rows": rows.get(h, [])}} for h in sorted(set(rows) | set(parts))]
    return incidents(hosts, lateral_map(hosts))


def incident_question(inc: dict, answers: dict) -> str:
    """What the model is asked of an incident: its leads' accounts (each lead's earlier answer, or its alerts when it
    wasn't asked), the edges between its hosts in the leads' windows and what the leads share; the account across
    hosts, in time order and cited."""
    parts = [f"Explain this incident across {len(inc['hosts'])} host(s) ({', '.join(inc['hosts'])}), "
             f"{inc['start']} to {inc['end']} (UTC). Its leads were joined by: {'; '.join(inc['reasons'])}.", "",
             "LEADS (each explained earlier, on its own host):"]
    per = max(600, INCIDENT_CHARS // max(1, len(inc["leads"])))
    for l in inc["leads"]:
        e = answers.get(l["key"]) or {}
        text = (e.get("answer") or "").strip()
        text = text.split("INDICATORS:", 1)[0].strip() if "INDICATORS:" in text else text
        parts.append(f"- {l['host']} {l['start']} to {l['end']}, score {l['score']}: "
                     + (text[:per] + (" ..." if len(text) > per else "") if text and not e.get("error")
                        else "(not explained) alerts: " + "; ".join(l["rules"])))
    if inc["edges"]:
        parts += ["", "LATERAL MOVEMENT in the leads' windows (from -> to, how, recorded by, first-last, accounts, "
                      "what ran, records):"]
        for r in inc["edges"][:INCIDENT_EDGES]:
            parts.append(f"- {_node(r['from'])} -> {_node(r['to'])}: {r['method']}, recorded by {r['recorder']}, "
                         f"{r['first']} to {r['last']}, x{r['count']}, as {', '.join(r['accounts'][:3]) or '?'}"
                         + (f", {'; '.join(r['details'][:2])[:160]}" if r["details"] else "")
                         + "".join(f" [{d}]" for d in r["_rec"][:2]))
    if inc["shared"]:
        parts += ["", "SHARED by leads on different hosts: " + "; ".join(
            f"{s['kind']} {s['value']} ({', '.join(s['hosts'])})" for s in inc["shared"][:12])]
    parts += ["", "Step 1 (optional): check a link that matters with search or get_records (the first logon from an "
              "address, what an account did on the next host).",
              "Then answer in exactly this form, with no verdict:",
              "WHAT HAPPENED ACROSS HOSTS: the events in time order, one line each: time (UTC), host, what happened, "
              "[doc_id]. Say how the activity moved from one host to the next (which logon, share or service), and "
              "which leads may be unrelated to the others.",
              "INDICATORS: accounts, IP addresses, host names, file paths, service and task names.",
              "OPEN QUESTIONS: what these records don't settle: hosts that weren't imaged, gaps in time, what to look "
              "at next.",
              "Cite records by their full 40-character doc_id in square brackets, copied exactly from the accounts "
              "above or the tool results."]
    return "\n".join(parts)


def _node(n: str) -> str:
    return n[5:] if n.startswith("host:") else n.split(":", 1)[-1]


def run_incidents(asker: Any, data: dict, leads: list[dict], parts: dict, path: Path, again: bool = False,
                  min_score: int = MIN_SCORE, out=sys.stderr, stop: Any = None) -> None:
    """The incidents into data["incidents"] (by id: its first lead), those at min_score or more explained, highest
    first; an incident explained before is asked again only when its leads changed (or with again)."""
    from theramin_core.core import case_leads
    found = case_incidents(leads, parts)
    old = {} if again else (data.get("incidents") or {})
    data["incidents"] = {}
    for inc in found:
        e = dict(old.get(inc["id"]) or {})
        if e.get("lead_keys") != [l["key"] for l in inc["leads"]]:
            e = {}
        e.update({k: v for k, v in inc.items() if k != "id"}, id=inc["id"], lead_keys=[l["key"] for l in inc["leads"]])
        data["incidents"][inc["id"]] = e
    _write(path, json.dumps(data, indent=1, ensure_ascii=False))
    _write(path.with_suffix(".md"), leads_markdown(data))
    todo = [e for e in data["incidents"].values() if e["score"] >= min_score and "answer" not in e]
    print(f"th_case_playbook.py: {len(found)} incident(s) across hosts, {len(todo)} to ask (score {min_score} or "
          "more)" + ("" if parts else "; no host's summary part is current, so no lateral movement joins them (option 6 "
                     "keeps it)"), file=out, flush=True)
    for n, e in enumerate(todo, 1):
        if stop is not None and stop.is_set():
            print(f"th_case_playbook.py: stopped, {n - 1} of {len(todo)} incident(s) asked", file=out, flush=True)
            break
        t = time.monotonic()
        e.update(asked=incident_question(e, data.get("leads") or {}),
                 at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        try:
            r = asker.ask(e["asked"], host=None, wait=True, max_chars=INCIDENT_CHARS + 8000)
            turn = asker.turn(r["conversation"], r["turn"])
            e.update(answer=turn.get("answer") or "", citations=turn.get("citations") or {},
                     tools=_tools(turn), usage=turn.get("usage"), error=turn.get("error"))
        except Exception as exc:  # noqa: BLE001 -- the model or its server: kept as this incident's error
            e.update(answer="", citations={}, tools=[], usage=None, error=f"{type(exc).__name__}: {exc}")
        e["seconds"] = round(time.monotonic() - t, 1)
        e["outcome"] = lead_outcome(e)
        data["updated"] = e["at"]
        _write(path, json.dumps(data, indent=1, ensure_ascii=False))
        _write(path.with_suffix(".md"), leads_markdown(data))
        print(f"[incident {n}/{len(todo)}] {', '.join(e['hosts'])} {e['start']} score {e['score']}: {e['outcome']} "
              f"({e['seconds']} s)" + (f" -- {e['error']}" if e.get("error") else ""), file=out, flush=True)


CASE_REGISTRY = Path("/var/lib/theramin/cases.tsv")   # theramin's: name, folder, first used (tab separated)


def case_folder(arg: Path, registry: Path = CASE_REGISTRY, root: Optional[str] = None) -> Optional[Path]:
    """The case folder arg names: a folder as given, else a case's name (`theramin playbook updated`), looked up in
    the case registry, then in TH_CASES_ROOT."""
    if arg.is_dir():
        return arg
    name = str(arg)
    if not name or "/" in name:
        return None
    try:
        for line in registry.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and parts[0] == name and Path(parts[1]).is_dir():
                return Path(parts[1])
    except OSError:
        pass
    if root is None:
        from theramin_core.core import resources
        root = resources.setting("TH_CASES_ROOT")
    if root and (Path(root) / name).is_dir():
        return Path(root) / name
    return None


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(description="Each host's alerts close in time, scored from their records, the highest "
                                            "explained by Ask AI from their window (one at a time); or, with --playbook, "
                                            "your own questions of every host.")
    p.add_argument("case", type=Path, help="The case folder, or its name")
    p.add_argument("--playbook", type=Path, default=None, help="Your own questions (TOML) of every host, instead of "
                   "the leads")
    p.add_argument("--hosts", default="", help="Only these hosts (comma-separated); default: every host of the case")
    p.add_argument("--llm-profile", default=None, help="A profile of the LLM settings; default: the shared LLM")
    p.add_argument("--again", action="store_true", help="Ask everything again (default: only what isn't answered)")
    p.add_argument("--leads", action="store_true", help="The leads (the default; kept for the command lines that name it)")
    p.add_argument("--min-score", type=int, default=MIN_SCORE, help="Explain the leads with this score or more "
                   "(default 3: a high alert, or a medium one with more; 1: all but those whose every alert matches a "
                   "known pattern); every lead is listed")
    p.add_argument("--allow-off-machine", action="store_true",
                   help="Run a profile that sends case data off this machine though the case hasn't allowed it")
    args = p.parse_args(argv)
    # the case server's LLM settings: its shared LLM (theramin's menu, option 5 then a)
    if "THERAMIN_LLM_CONFIG" not in os.environ and SERVER_LLM.exists():
        os.environ["THERAMIN_LLM_CONFIG"] = str(SERVER_LLM)
        os.environ.setdefault("THERAMIN_LLM_KEYS", str(SERVER_KEYS))
    from theramin_core.core import case_ask, llm_config
    folder = case_folder(args.case)
    if folder is None:
        sys.exit(f"th_case_playbook.py: {args.case} isn't a case folder, nor the name of one (the case registry, "
                 f"{CASE_REGISTRY}, or a folder of that name in TH_CASES_ROOT)")
    args.case = folder
    try:
        pb = load(args.playbook) if args.playbook else None
        llm_config.apply_keys()
        cfg = llm_config.load()
        if not (args.llm_profile or cfg.default):
            # the shared LLM is set in theramin's menu: say where, not which file to create
            sys.exit("th_case_playbook.py: no shared AI model (LLM) is set up. Set it in theramin's menu first: "
                     "option 5 (Case server), then a (Ollama, LM Studio, vLLM or Claude).")
        profile = cfg.get(args.llm_profile)
        state = state_folder(args.case)
        state.mkdir(parents=True, exist_ok=True)
        if profile.needs_consent and llm_config.case_consent(state, profile) is None and not args.allow_off_machine:
            sys.exit(f"th_case_playbook.py: {profile.name} sends case data to {profile.endpoint}, and the case hasn't "
                     "allowed that: allow it on the Ask page, or pass --allow-off-machine")
        asker = case_ask.Asker([args.case], profile.build(), max_steps=profile.steps, log=state / "playbook-ask.log")
    except (PlaybookError, llm_config.LLMConfigError) as exc:
        sys.exit(f"th_case_playbook.py: {exc}")
    hosts = sorted(asker.case.hosts)
    if args.hosts:
        want = [h.strip() for h in args.hosts.split(",") if h.strip()]
        missing = [h for h in want if h not in asker.case.hosts]
        if missing:
            sys.exit(f"th_case_playbook.py: no host {', '.join(missing)} in the case; hosts: {', '.join(hosts)}")
        hosts = want
    if not hosts:
        sys.exit("th_case_playbook.py: the case has no processed host")
    if pb is None:
        asker = lead_asker([args.case], asker.provider, log=state / "playbook-ask.log")
        path = state / "leads.json"
        try:
            data = run_leads(asker, args.case, hosts, path, again=args.again, model=asker.provider.label,
                             min_score=args.min_score)
        except KeyboardInterrupt:
            print(f"\nth_case_playbook.py: stopped; every lead explained so far is kept in {path}: run it again to go "
                  "on where it stopped", file=sys.stderr)
            return 130
        entries = [e for e in data["leads"].values() if "outcome" in e]
    else:
        path = results_path(state, pb)
        data = run(asker, args.case, hosts, pb, path, again=args.again, model=asker.provider.label)
        entries = list(data["answers"].values())
    counts: dict[str, int] = {}
    for e in entries:
        counts[e["outcome"]] = counts.get(e["outcome"], 0) + 1
    print("th_case_playbook.py: " + ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
          + f" -> {path.with_suffix('.md')}", file=sys.stderr)
    return 1 if counts.get("error") else 0


if __name__ == "__main__":
    sys.exit(main())
