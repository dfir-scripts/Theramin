#!/usr/bin/env python3
"""
case_ask_eval.py
================
Scores an LLM on the Ask panel's job: questions about one case, asked
through case_ask.Asker with case_mcp's tools, each answer checked against
what the case really holds. Installed as th_case_ask_eval.py:

    th_case_ask_eval.py ~/cases/sample-case reference/evals/sample-case.toml --llm-profile local [--repeat 3] [--json out.json]

The eval file (TOML), checks written from the case's own records:

    case = "sample-case"
    [[question]]
    id = "defender-threat"
    ask = "What threat did Windows Defender detect on TESTDC02, and what was its path?"
    host = "TESTDC02"                        # optional: the host the question is about
    follow_up = false                         # true: in the previous question's conversation
    match = ["BlockMpTamperProtectedContent"]  # regexes (case-insensitive), each must match the answer
    not_match = ["no .*detect"]               # none may match
    cite_any = ["e21d9ae4..."]                # at least one of these doc_ids cited
    cite_types = ["evtx:event_id_1116"]       # at least one citation of an artifact_type starting so
    min_citations = 1
    tools_any = ["alerts", "saved_query:defender_detections"]   # at least one of these tool calls

Every answer also fails if it cites an ID that isn't a record in the case.
A profile that needs the case's permission (llm_config.py) runs only if the
case has given it, or with --allow-off-machine.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import tomllib
from pathlib import Path
from typing import Any, Optional

CHECK_KEYS = {"match", "not_match", "cite_any", "cite_types", "min_citations", "tools_any"}
QUESTION_KEYS = CHECK_KEYS | {"id", "ask", "host", "follow_up", "note"}


class EvalError(ValueError):
    pass


def load_eval(path: Path) -> dict:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise EvalError(f"{path}: {exc}") from exc
    questions = data.get("question") or []
    if not questions:
        raise EvalError(f"{path}: no [[question]]")
    seen = set()
    for i, q in enumerate(questions):
        where = f"{path} question {q.get('id') or i + 1}"
        unknown = set(q) - QUESTION_KEYS
        if unknown:
            raise EvalError(f"{where}: unknown key(s) {', '.join(sorted(unknown))}")
        if not q.get("id") or not q.get("ask"):
            raise EvalError(f"{where}: id and ask are required")
        if q["id"] in seen:
            raise EvalError(f"{where}: id used twice")
        seen.add(q["id"])
        if not set(q) & CHECK_KEYS:
            raise EvalError(f"{where}: no checks ({', '.join(sorted(CHECK_KEYS))})")
        for key in ("match", "not_match"):
            for rx in q.get(key) or []:
                try:
                    re.compile(rx)
                except re.error as exc:
                    raise EvalError(f"{where}: {key} {rx!r}: {exc}") from exc
        if i == 0 and q.get("follow_up"):
            raise EvalError(f"{where}: the first question can't be a follow-up")
    return data


def select(ev: dict, only: list[str]) -> dict:
    """The questions named in only, each follow-up with the questions it follows (it needs their conversation)."""
    qs = ev["question"]
    unknown = set(only) - {q["id"] for q in qs}
    if unknown:
        raise EvalError(f"no question {', '.join(sorted(unknown))} (have: {', '.join(q['id'] for q in qs)})")
    keep = set()
    for i, q in enumerate(qs):
        if q["id"] in only:
            j = i
            while j >= 0:
                keep.add(j)
                if not qs[j].get("follow_up"):
                    break
                j -= 1
    return {**ev, "question": [q for i, q in enumerate(qs) if i in keep]}


def _tool_names(turn: dict) -> list[str]:
    names = []
    for e in turn.get("events") or []:
        if e.get("type") == "tool":
            names.append(e.get("name") or "")
            if e.get("name") == "saved_query":
                names.append("saved_query:" + str((e.get("arguments") or {}).get("name") or ""))
    return names


def score(q: dict, turn: dict) -> list[dict]:
    """One result per check: {"check", "ok", "detail"}."""
    answer = turn.get("answer") or ""
    cited = turn.get("citations") or {}
    real = {i: c for i, c in cited.items() if c}
    out = []
    if turn.get("error"):
        out.append({"check": "no error", "ok": False, "detail": turn["error"]})
    for rx in q.get("match") or []:
        out.append({"check": f"match {rx}", "ok": bool(re.search(rx, answer, re.I))})
    for rx in q.get("not_match") or []:
        m = re.search(rx, answer, re.I)
        out.append({"check": f"not_match {rx}", "ok": not m, "detail": m.group(0) if m else None})
    if q.get("cite_any"):
        hit = sorted(set(q["cite_any"]) & set(real))
        out.append({"check": "cite_any", "ok": bool(hit), "detail": hit or None})
    if q.get("cite_types"):
        types = sorted({c.get("artifact_type") or "" for c in real.values()})
        ok = any(t.startswith(p) for t in types for p in q["cite_types"])
        out.append({"check": f"cite_types {', '.join(q['cite_types'])}", "ok": ok, "detail": types})
    if q.get("min_citations"):
        out.append({"check": f"min_citations {q['min_citations']}", "ok": len(real) >= q["min_citations"],
                    "detail": len(real)})
    if q.get("tools_any"):
        used = _tool_names(turn)
        out.append({"check": f"tools_any {', '.join(q['tools_any'])}", "ok": bool(set(used) & set(q["tools_any"])),
                    "detail": used})
    invalid = sorted(i for i, c in cited.items() if not c)
    out.append({"check": "every citation is a record in the case", "ok": not invalid, "detail": invalid or None})
    return out


def run(asker: Any, ev: dict, repeat: int = 1, out=sys.stderr) -> dict:
    report: dict[str, Any] = {"case": ev.get("case"), "runs": []}
    for n in range(repeat):
        conv: Optional[str] = None
        results = []
        for q in ev["question"]:
            t = time.monotonic()
            r = asker.ask(q["ask"], conversation=conv if q.get("follow_up") else None, host=q.get("host"), wait=True)
            conv = r["conversation"]
            turn = asker.turn(conv, r["turn"])
            checks = score(q, turn)
            ok = all(c["ok"] for c in checks)
            results.append({"id": q["id"], "ok": ok, "seconds": round(time.monotonic() - t, 1), "checks": checks,
                            "answer": turn.get("answer"), "tools": _tool_names(turn), "usage": turn.get("usage"),
                            "cite_retry": turn.get("cite_retry")})
            print(f"[{n + 1}/{repeat}] {'PASS' if ok else 'FAIL'} {q['id']} ({results[-1]['seconds']} s)"
                  + (" (sent back to cite)" if turn.get("cite_retry") else "")
                  + "".join(f"\n    failed: {c['check']}" + (f" -- {c.get('detail')}" if c.get("detail") else "")
                            for c in checks if not c["ok"]), file=out, flush=True)
        report["runs"].append(results)
    ids = [q["id"] for q in ev["question"]]
    report["by_question"] = {i: sum(r["ok"] for run_ in report["runs"] for r in run_ if r["id"] == i) / repeat for i in ids}
    report["passed"] = sum(r["ok"] for run_ in report["runs"] for r in run_)
    report["asked"] = len(ids) * repeat
    report["score"] = round(report["passed"] / report["asked"], 3) if report["asked"] else 0.0
    return report


def main() -> None:
    p = argparse.ArgumentParser(description="Score an LLM on questions about a case (the Ask panel's job).")
    p.add_argument("case", type=Path, help="The case folder (or host folder / .duckdb files, as th_case_query.py)")
    p.add_argument("eval", type=Path, help="The eval file (TOML): questions and their checks")
    p.add_argument("--llm-profile", metavar="NAME", default=None, help="A profile from the LLM configuration "
                   "(llm_config.py); default: its default profile")
    p.add_argument("--repeat", type=int, default=1, help="Ask the whole set this many times (answers vary)")
    p.add_argument("--only", metavar="ID,...", help="Only these questions (and those a follow-up follows)")
    p.add_argument("--json", type=Path, help="Write the full report here")
    p.add_argument("--allow-off-machine", action="store_true",
                   help="Run a profile that needs the case's permission even though the case hasn't given it")
    args = p.parse_args()
    from theramin_core.core import case_ask, llm_config
    try:
        ev = load_eval(args.eval)
        if args.only:
            ev = select(ev, [i.strip() for i in args.only.split(",") if i.strip()])
    except EvalError as exc:
        sys.exit(f"th_case_ask_eval.py: {exc}")
    cfg = llm_config.load()
    for problem in cfg.problems:
        print(f"th_case_ask_eval.py: WARNING: {problem}", file=sys.stderr)
    try:
        profile = cfg.get(args.llm_profile)
        case_dir = args.case if args.case.is_dir() else args.case.parent
        if profile.needs_consent and llm_config.case_consent(case_dir, profile) is None and not args.allow_off_machine:
            sys.exit(f"th_case_ask_eval.py: {profile.name} sends case data to {profile.endpoint}, and {case_dir} "
                     "hasn't allowed that: allow it in the case summary's Ask panel, or pass --allow-off-machine")
        asker = case_ask.Asker([args.case], profile.build(), max_steps=profile.steps)
    except llm_config.LLMConfigError as exc:
        sys.exit(f"th_case_ask_eval.py: {exc}")
    print(f"th_case_ask_eval.py: {len(ev['question'])} questions x {args.repeat} with {asker.provider.label}",
          file=sys.stderr)
    report = run(asker, ev, max(1, args.repeat))
    report.update(profile=profile.describe(), eval=str(args.eval))
    if args.json:
        args.json.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(f"th_case_ask_eval.py: {report['passed']} of {report['asked']} answers passed (score {report['score']})"
          + (f" -> {args.json}" if args.json else ""), file=sys.stderr)


if __name__ == "__main__":
    main()
