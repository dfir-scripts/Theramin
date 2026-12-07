#!/usr/bin/env python3
"""SigmaHQ's Linux rules (github.com/SigmaHQ/sigma, Detection Rule License 1.1) and a matcher for them, used by the case
summary's Sigma page for Linux hosts (case_report/linux_sigma.py).

Kept in reference/sigma/: linux_rules.json (every rule of a release's rules/linux/ and its emerging-threats rules
for product linux, each as its YAML reads, with its path and its YAML text as written: the page shows a rule with no
network), SOURCE.json (the release, when, the archive's SHA-256)
LICENSE.md (the release's: its rules are under the Detection Rule License 1.1) and LICENSE.Detection.Rules.md (that
licence's text, from github.com/SigmaHQ/Detection-Rule-License: each rule's author, a link to it and the licence are
kept, which the page does).
Refresh: scripts/update_sigma.sh [RELEASE | ARCHIVE] (fetches the latest release, or a tag, or reads a downloaded
archive), then reinstall.

The matcher follows the Sigma specification (sigma-specification, v2) for what these rules use:
- a value matches case-insensitively, whole, with * and ? as wildcards (\\* \\? \\\\ for the characters themselves);
  contains, startswith and endswith put * around it; all needs every value of a list (else any one); re is a
  regular expression searched in the value, case-sensitive unless |i (|m, |s too); cidr an address in a network; a
  number or true/false compares as its text; null matches a field that is missing or empty;
- a selection: a map (every field), a list of maps (any one), or a list of values (keywords: any one anywhere in the
  event's text; a map with the empty field name and modifiers, such as '|all', is keywords too);
- the condition: and, or, not, parentheses, "1 of" / "all of" a selection name or a name with * or "them"; a list
  of conditions is any one. Aggregations (| count() ...) and any other modifier make a rule unsupported: it is
  listed as such, never run.
compile_rule() gives what a rule needs (fields, keywords) so the page applies it only to data that has those fields:
a rule that needs ParentImage isn't run on shell history, rather than run and passed.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import io
import itertools
import ipaddress
import json
import re
import sys
import tarfile
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

HERE = Path(__file__).resolve().parent
RULES_DIR = HERE / "reference" / "sigma"
RULES = RULES_DIR / "linux_rules.json"
SOURCE = RULES_DIR / "SOURCE.json"
LICENSE = RULES_DIR / "LICENSE.md"                     # the release's
DRL = RULES_DIR / "LICENSE.Detection.Rules.md"          # the Detection Rule License 1.1's text (not refreshed)
DRL_NAME = "Detection Rule License (DRL) 1.1"
LATEST_URL = "https://api.github.com/repos/SigmaHQ/sigma/releases/latest"
ARCHIVE_URL = "https://github.com/SigmaHQ/sigma/archive/refs/tags/{}.tar.gz"
RULE_URL = "https://github.com/SigmaHQ/sigma/blob/{}/{}"
FOLDERS = ("rules/linux/", "rules-emerging-threats/")
MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr"}


class Unsupported(ValueError):
    """A rule this matcher doesn't run (the reason is the message)."""


# ---------------------------------------------------------------------------
# Values

def _wild(value: str) -> str:
    """A Sigma value as a regular expression: * and ? wildcards, \\* \\? \\\\ escapes, the rest literal."""
    out, i = [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return "".join(out)


def _text(v) -> Optional[str]:
    if v is None:
        return None
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _literal(value: str) -> str:
    """The longest piece of a Sigma value with no wildcard in it (escapes read as their characters), lower case; ""
    when it isn't ASCII (Python's case-insensitive match folds a few letters lower() doesn't)."""
    pieces, cur, i = [], [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            cur.append(value[i + 1])
            i += 2
            continue
        if c in "*?":
            pieces.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    pieces.append("".join(cur))
    best = max(pieces, key=len).lower()
    return best if best.isascii() else ""


def _matcher(src: str, literal: str = "") -> Callable[[str], bool]:
    """A whole, case-insensitive match of src, as a search where src starts or ends with .* (the same result, without
    the backtracking a whole match of .*a.*b.* does on a long line); first, whether the value's longest literal piece
    is in the text at all (a plain substring test, far quicker than a regex that can't skip ahead under re.I)."""
    lead, trail = src.startswith(".*"), src.endswith(".*") and not src.endswith("\\.*")
    core = src[2 if lead else 0:len(src) - (2 if trail else 0)]
    if lead and trail:
        rx = re.compile(core, re.I | re.S)
        f = lambda s: rx.search(s) is not None
    elif lead:
        rx = re.compile(f"(?:{core})\\Z", re.I | re.S)
        f = lambda s: rx.search(s) is not None
    else:
        rx = re.compile(src, re.I | re.S)
        f = (lambda s: rx.match(s) is not None) if trail else (lambda s: rx.fullmatch(s) is not None)
    if len(literal) < 2:
        return f
    return lambda s: literal in s.lower() and f(s)


@dataclass
class FieldTest:
    name: str                   # "" for keywords
    mods: tuple
    values: list
    test: Callable = field(repr=False, default=None)
    sources: Optional[list] = None   # the values as regular expressions: whole and case-insensitive ("full"), or for
    mode: str = "full"               # |re searched as written ("search", "search_i"); None: no anchor (cidr, null)

    def __post_init__(self):
        bad = [m for m in self.mods if m not in MODIFIERS]
        if bad:
            raise Unsupported(f"the modifier {'|'.join(bad)}")
        if any(isinstance(v, (dict, list)) for v in self.values):
            raise Unsupported(f"a nested value in {self.name or 'keywords'}")
        mods = set(self.mods)
        every = "all" in mods
        if "re" in mods:
            flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
            self.sources = [str(v) for v in self.values][:1 if every else None]
            self.mode = "search_i" if "i" in mods else "search"
            try:
                pats = [re.compile(str(v), flags) for v in self.values]
            except re.error as exc:
                raise Unsupported(f"a regular expression Python can't read ({exc})")
            one = lambda s, p: s is not None and p.search(s) is not None
        elif "cidr" in mods:
            try:
                pats = [ipaddress.ip_network(str(v), strict=False) for v in self.values]
            except ValueError as exc:
                raise Unsupported(f"a network that isn't one ({exc})")

            def one(s, p):
                try:
                    return s is not None and ipaddress.ip_address(s.strip("[]")) in p
                except ValueError:
                    return False
        else:
            pre = ".*" if mods & {"contains", "endswith"} or not self.name else ""
            post = ".*" if mods & {"contains", "startswith"} or not self.name else ""
            pats, srcs = [], []
            for v in self.values:
                t = _text(v)
                srcs.append(None if t is None else pre + _wild(t) + post)
                pats.append(None if t is None else _matcher(pre + _wild(t) + post, _literal(t)))
            self.sources = None if None in srcs else (srcs[:1] if every else srcs)

            def one(s, p):
                if p is None:
                    return s in (None, "")
                return s is not None and p(s)
        if not pats:
            raise Unsupported(f"no value for {self.name or 'keywords'}")
        self.test = (lambda s: all(one(s, p) for p in pats)) if every else (lambda s: any(one(s, p) for p in pats))


def _field_tests(sel) -> list[list[FieldTest]]:
    """A selection as OR of AND of field tests."""
    if isinstance(sel, dict):
        tests = []
        for key, val in sel.items():
            name, *mods = str(key).split("|")
            vals = val if isinstance(val, list) else [val]
            tests.append(FieldTest(name, tuple(mods), vals))
        return [tests]
    if isinstance(sel, list):
        if all(isinstance(x, dict) for x in sel):
            return [t for x in sel for t in _field_tests(x)]
        if all(not isinstance(x, (dict, list)) for x in sel):
            return [[FieldTest("", (), list(sel))]]
    if isinstance(sel, (str, int)):
        return [[FieldTest("", (), [sel])]]
    raise Unsupported("a selection of mixed maps and values")


# ---------------------------------------------------------------------------
# Conditions

_TOKEN = re.compile(r"\s*(\(|\)|1 of\s+[\w*]+|all of\s+[\w*]+|[A-Za-z_][\w*]*|\S+)")


def _tokens(cond: str) -> list[str]:
    out, pos = [], 0
    cond = cond.strip()
    while pos < len(cond):
        m = _TOKEN.match(cond, pos)
        if not m:
            raise Unsupported(f"a condition this matcher can't read: {cond!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


class _Parser:
    """and / or / not / ( ) / 1 of X / all of X over the selection names -> a function(results) -> bool."""

    def __init__(self, tokens: list[str], names: list[str]):
        self.t, self.i, self.names = tokens, 0, names

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def parse(self):
        f = self.or_()
        if self.peek() is not None:
            raise Unsupported(f"the condition's {self.peek()!r}")
        return f

    def or_(self):
        f = self.and_()
        while self.peek() == "or":
            self.take()
            a, b = f, self.and_()
            f = lambda r, a=a, b=b: a(r) or b(r)
        return f

    def and_(self):
        f = self.not_()
        while self.peek() == "and":
            self.take()
            a, b = f, self.not_()
            f = lambda r, a=a, b=b: a(r) and b(r)
        return f

    def not_(self):
        if self.peek() == "not":
            self.take()
            a = self.not_()
            return lambda r, a=a: not a(r)
        return self.atom()

    def atom(self):
        tok = self.take()
        if tok is None:
            raise Unsupported("a condition that ends too soon")
        if tok == "(":
            f = self.or_()
            if self.take() != ")":
                raise Unsupported("a condition's parentheses")
            return f
        m = re.fullmatch(r"(1|all) of\s+([\w*]+)", tok)
        if m:
            pat = m[2]
            names = [n for n in self.names if not n.startswith("_")] if pat == "them" else \
                [n for n in self.names if re.fullmatch(_wild(pat), n)]
            if not names:
                raise Unsupported(f"{tok!r} names no selection")
            if m[1] == "1":
                return lambda r, ns=tuple(names): any(r(n) for n in ns)
            return lambda r, ns=tuple(names): all(r(n) for n in ns)
        if tok in ("and", "or", ")") or tok.startswith("|") or tok == "|":
            raise Unsupported(f"the condition's {tok!r}")
        if tok not in self.names:
            raise Unsupported(f"the condition names {tok!r}, which isn't a selection")
        return lambda r, n=tok: r(n)


# ---------------------------------------------------------------------------
# Rules

@dataclass
class Rule:
    id: str
    title: str
    level: str
    status: str
    category: Optional[str]
    service: Optional[str]
    product: Optional[str]
    fields: frozenset            # the field names it reads
    keywords: bool               # whether it reads the event's text
    path: str
    meta: dict
    check: Callable = field(repr=False, default=None)
    sels: dict = field(repr=False, default_factory=dict)
    funcs: list = field(repr=False, default_factory=list)

    def matches(self, event: dict, text: str = "") -> bool:
        return self.check(event, text)

    def prefilter(self, fields: set, exists: bool = False) -> Optional[list]:
        """[(field, [regex sources] or None, mode)]: an event can only match when one of these holds -- a source matches
        the field ("" is the event's text) as mode says, or (sources None) the field is there -- or None when that
        can't be said. Each selection is anchored by a test on one of `fields` in each of its alternatives (with
        `exists`, any field the event would need to have); the anchored ones are enough when the condition is false
        whenever they all are, whatever the others are (every combination of those is tried)."""
        anchors: dict = {}
        for name, alts in self.sels.items():
            got = []
            for tests in alts:
                t = next((t for t in tests if t.name in fields and t.sources), None)
                if t is not None:
                    got.append((t.name, t.sources, t.mode))
                    continue
                t = next((t for t in tests if exists and t.name and None not in [_text(v) for v in t.values]), None)
                if t is None:
                    got = None
                    break
                got.append((t.name, None, "exists"))
            if got:
                anchors[name] = got
        if not anchors or len(self.sels) > 12:
            return None

        def enough(chosen) -> bool:   # the condition is false whenever the chosen selections all are
            free = [n for n in self.sels if n not in chosen]
            for bits in range(1 << len(free)):
                on = {n for i, n in enumerate(free) if bits >> i & 1}
                if any(f(lambda n: n in on) for f in self.funcs):
                    return False
            return True

        def specific(chosen) -> int:  # the shortest literal any of their patterns needs: longer lets fewer rows by
            lens = [len(re.sub(r"\.\*|\.|\\", "", src or "")) if src else 0
                    for n in chosen for _, srcs, _ in anchors[n] for src in (srcs or [None])]
            return min(lens) if lens else 0
        # the fewest selections that are enough (one of an "and" is), the most specific of those
        names = list(anchors)
        for size in range(1, len(names) + 1):
            ok = [c for c in itertools.combinations(names, size) if enough(set(c))]
            if ok:
                best = max(ok, key=specific)
                return [a for n in best for a in anchors[n]]
        return None


def compile_rule(raw: dict) -> Rule:
    det = raw.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise Unsupported("no detection")
    if "timeframe" in det:
        raise Unsupported("a timeframe (a correlation)")
    sels = {k: _field_tests(v) for k, v in det.items() if k != "condition"}
    conds = det["condition"] if isinstance(det["condition"], list) else [det["condition"]]
    if any("|" in str(c) for c in conds):
        raise Unsupported("an aggregation (| ...)")
    funcs = [_Parser(_tokens(str(c)), list(sels)).parse() for c in conds]
    fields = frozenset(t.name for alts in sels.values() for tests in alts for t in tests if t.name)
    keywords = any(not t.name for alts in sels.values() for tests in alts for t in tests)

    def check(event: dict, text: str) -> bool:
        memo: dict = {}

        def result(name: str) -> bool:
            if name not in memo:
                memo[name] = any(all(t.test(text if not t.name else _text(event.get(t.name))) for t in tests)
                                 for tests in sels[name])
            return memo[name]
        return any(f(result) for f in funcs)

    ls = raw.get("logsource") or {}
    meta = {k: raw.get(k) for k in ("description", "author", "date", "modified", "references", "falsepositives", "tags")}
    return Rule(str(raw.get("id")), str(raw.get("title")), str(raw.get("level") or "informational"),
                str(raw.get("status") or ""), ls.get("category"), ls.get("service"), ls.get("product"), fields, keywords,
                raw.get("_path", ""), meta, check, sels, funcs)


@functools.lru_cache(maxsize=1)
def load() -> list[dict]:
    try:
        data = json.loads(RULES.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return data.get("rules", []) if isinstance(data, dict) else []


@functools.lru_cache(maxsize=1)
def compiled() -> tuple[list[Rule], list[dict]]:
    """(rules that run, [{id, title, level, path, why}] that don't)."""
    ok, bad = [], []
    for raw in load():
        try:
            ok.append(compile_rule(raw))
        except Unsupported as exc:
            bad.append({"id": raw.get("id"), "title": raw.get("title"), "level": raw.get("level"),
                        "path": raw.get("_path"), "why": str(exc)})
    return ok, bad


def source() -> dict:
    try:
        return json.loads(SOURCE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


@functools.lru_cache(maxsize=1)
def _texts() -> dict:
    return {str(r.get("id")): r.get("_yaml") for r in load()}


def rule_text(rule_id: str):
    """A rule's YAML as SigmaHQ wrote it (None for a catalogue from before the text was kept)."""
    return _texts().get(str(rule_id))


def rule_url(path: str) -> str:
    return RULE_URL.format(source().get("release") or "master", path)


# ---------------------------------------------------------------------------
# Refreshing (scripts/update_sigma.sh)

def _linux(path: str, rule: dict) -> bool:
    if not path.endswith(".yml") or not path.startswith(FOLDERS):
        return False
    return path.startswith("rules/linux/") or (rule.get("logsource") or {}).get("product") == "linux"


def rules_from_archive(raw: bytes) -> tuple[list[dict], bytes, str]:
    """(the Linux rules, the licence's text, the archive's top folder) from a SigmaHQ release archive (.tar.gz)."""
    import yaml
    rules, licence, top = [], b"", ""
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split("/", 1)
            if len(parts) < 2:
                continue
            top, rel = parts
            data = tar.extractfile(m).read()
            if rel == "LICENSE":
                licence = data
            elif rel.endswith(".yml") and rel.startswith(FOLDERS):
                try:
                    doc = yaml.safe_load(data.decode("utf-8"))
                except (yaml.YAMLError, UnicodeDecodeError):
                    continue
                if isinstance(doc, dict) and _linux(rel, doc):
                    doc["_path"] = rel
                    doc["_yaml"] = data.decode("utf-8")      # the rule as written, for the page with no network
                    rules.append(json.loads(json.dumps(doc, default=str)))
    rules.sort(key=lambda r: r["_path"])
    return rules, licence, top


def update(raw: bytes, origin: str, release: Optional[str]) -> dict:
    rules, licence, top = rules_from_archive(raw)
    if len(rules) < 100 or not licence:
        raise ValueError(f"not a SigmaHQ release: {len(rules)} Linux rules, {'a' if licence else 'no'} LICENSE")
    if DRL_NAME not in licence.decode("utf-8", "replace"):
        raise ValueError(f"the release's LICENSE doesn't name the {DRL_NAME}: read it before shipping these rules")
    release = release or (top[len("sigma-"):] if top.startswith("sigma-") else None)
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    RULES.write_text(json.dumps({"rules": rules}, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
    LICENSE.write_bytes(licence)
    meta = {"url": origin, "release": release, "fetched": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sha256": hashlib.sha256(raw).hexdigest(), "rules": len(rules),
            "licence": f"{DRL_NAME} (LICENSE.Detection.Rules.md, https://github.com/SigmaHQ/Detection-Rule-License)"}
    SOURCE.write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    load.cache_clear()
    compiled.cache_clear()
    _texts.cache_clear()
    return meta


def _fetch(url: str, accept: str = "*/*") -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "theramin-sigma-update", "Accept": accept})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Refresh SigmaHQ's Linux rules in reference/sigma/.")
    ap.add_argument("what", nargs="?", help="a release tag (r2026-07-01) or a downloaded release .tar.gz "
                                             "(default: the latest release)")
    args = ap.parse_args(argv)
    if args.what and Path(args.what).is_file():
        raw, origin, release = Path(args.what).read_bytes(), args.what, None
    else:
        release = args.what or json.loads(_fetch(LATEST_URL, "application/vnd.github+json"))["tag_name"]
        origin = ARCHIVE_URL.format(release)
        raw = _fetch(origin)
    try:
        meta = update(raw, origin, release)
    except (ValueError, tarfile.TarError) as exc:
        print(f"refused, nothing changed: {exc}", file=sys.stderr)
        return 1
    ok, bad = compiled()
    print(f"{RULES}: {meta['rules']} rules from SigmaHQ {meta['release']}, {len(ok)} run, {len(bad)} unsupported; "
          f"SHA-256 {meta['sha256']}")
    for b in bad:
        print(f"  unsupported: {b['path']}: {b['why']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
