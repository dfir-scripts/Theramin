"""Keyword lists: run many search terms against a case's records in ClickHouse at once, and keep lists to reuse.

A list is text, one term per line: each term is matched as written (spaces included), case-insensitively, as a
substring of a record's searchable text -- the same test as the record search, so a term's count is what searching
"<term>" there gives. Blank lines and lines starting with # are ignored; "# title:" and "# description:" lines at
the top name the list.

Lists:
  - stock: theramin's own, in reference/keywords/*.txt, read-only (copy one to change it);
  - saved: the user's, in THERAMIN_KEYWORDS_DIR, else ~/.config/theramin/keywords (the case service:
    /var/lib/theramin-cases/keywords), shared by every case the server serves;
  - the case's IOC list (id "case:iocs"): one per case, CASE_FILE in the folder the server keeps that case's state
    in (the one-case server: the case folder; the service: its state folder for the case).

Running: one pass over the records finds every term, with ClickHouse's Hyperscan matcher (multiMatchAllIndices; each
term a case-insensitive literal pattern). 64 terms over 11.5M records: 3.2 s, against 35 s for
multiSearchAllPositionsCaseInsensitive, which slows as terms are added. A server that can't use Hyperscan (no SSSE3,
allow_hyperscan off) falls back to multiSearch, in batches of 255 (its limit).
"""
from __future__ import annotations

import contextlib
import hashlib
import os
import re
import socket
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

STOCK_DIR = Path(__file__).parent / "reference" / "keywords"
MAX_TERMS = 1000     # per run
MAX_TERM = 200       # characters per term
MIN_TERM = 3         # shorter terms match nearly everything ("net", "sc")
BATCH = 255          # ClickHouse's multiSearch* needle limit (the fallback)
MAX_TEXT = 200_000   # characters of a list (saved or uploaded)
# Records that only list a file or key -- $MFT, USN, the registry key timeline, CLSID registrations -- name every
# program on the volume (WinSxS copies of nslookup.exe, makecab.exe, ...): left out by default, so a hit is a
# program's use (an event, a command line, an execution artifact), not its presence. As the record search's filters.
FILE_LISTING_TYPES = ("mft_entry", "usnjrnl_record", "registry:key_last_write", "classes:clsid")
FILE_LISTING_FILTERS = [f"-artifact_type:{t}" for t in FILE_LISTING_TYPES]
CASE_FILE = "case_iocs.txt"
CASE_ID = "case:iocs"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}")
_HEADER = re.compile(r"^#\s*(title|description):\s*(.*)$", re.I)


class KeywordError(ValueError):
    pass


class KeywordConflict(KeywordError):
    """A save or delete refused: the list changed (or appeared, or went) since the page that sent it was opened.
    current: its text now (None: gone); version: its version now; changed: when (ISO UTC, or None)."""
    def __init__(self, message: str, current: Optional[str], version: str, changed: Optional[str]):
        super().__init__(message)
        self.current, self.version, self.changed = current, version, changed


def user_dir() -> Path:
    """The saved lists: THERAMIN_KEYWORDS_DIR, else the shared state's keywords/ (every machine's), else the user's."""
    env = os.environ.get("THERAMIN_KEYWORDS_DIR")
    if env:
        return Path(env)
    try:
        from theramin_core.core.resources import shared_state
        shared = shared_state()
    except ImportError:
        shared = None
    return shared / "keywords" if shared else Path(os.path.expanduser("~/.config/theramin/keywords"))


NO_FILE = "none"
LOCK_STALE_SECONDS = 30
LOCK_WAIT_SECONDS = 5


def version_of(path: Path) -> str:
    """A list file's version: the SHA-256 of its bytes (not its time: clocks differ between machines and SMB's times
    are coarse); "none" when there is no file."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return NO_FILE


def versions(case_dir: Optional[Path] = None) -> dict:
    """{"case": the case's IOC list's version (None without a case), "saved": {name: version}}: put in the page, sent
    back with a save or delete."""
    saved = {}
    try:
        for f in user_dir().glob("*.txt"):
            saved[f.stem] = version_of(f)
    except OSError:
        pass
    return {"case": version_of(case_dir / CASE_FILE) if case_dir is not None else None, "saved": saved}


@contextlib.contextmanager
def _locked(path: Path):
    """An exclusive lock beside the list (.<name>.lock, made with an exclusive create: atomic on SMB as locally) for
    the check-and-write, so two saves arriving together can't both pass the check. A lock older than
    LOCK_STALE_SECONDS is a crashed writer's: taken over."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(f".{path.name}.lock")
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            break
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > LOCK_STALE_SECONDS:
                    lock.unlink()
                    continue
            except FileNotFoundError:
                continue
            if time.monotonic() > deadline:
                raise KeywordError("the list is being saved from another page: try again") from None
            time.sleep(0.1)
    try:
        os.write(fd, f"{socket.gethostname()} {os.getpid()}\n".encode())
        os.close(fd)
        yield
    finally:
        try:
            lock.unlink()
        except FileNotFoundError:
            pass


def _check_version(path: Path, expected: Optional[str], label: str, text: Optional[str] = None) -> None:
    """expected None: no check (callers other than the page). Else the file must be as the page saw it."""
    if expected is None:
        return
    now = version_of(path)
    if now == expected:
        return
    current, changed = None, None
    if now != NO_FILE:
        current = path.read_text(encoding="utf-8", errors="replace")
        changed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(path.stat().st_mtime))
    if now == NO_FILE:
        msg = f"{label} was deleted since this page was opened: nothing changed"
    elif expected == NO_FILE:
        msg = f"{label} already exists (saved {changed}), and this page hasn't seen it: nothing changed"
    else:
        msg = f"{label} was changed since this page was opened (at {changed}): nothing changed"
    if current is not None and text is not None:
        mine, theirs = set(t.lower() for t in parse(text)[0]), parse(current)[0]
        only_theirs = [t for t in theirs if t.lower() not in mine]
        if only_theirs:
            msg += f"; the saved copy has {len(only_theirs)} term(s) yours doesn't"
    raise KeywordConflict(msg, current, now, changed)


def parse(text: str) -> tuple[list[str], list[str]]:
    """(terms in order, each once ignoring case; problems: lines skipped and why)."""
    terms, seen, problems = [], set(), []
    for n, line in enumerate((text or "").splitlines(), 1):
        term = line.strip()
        if not term or term.startswith("#"):
            continue
        if len(term) < MIN_TERM:
            problems.append(f"line {n}: {term!r} is shorter than {MIN_TERM} characters (it would match almost everything)")
            continue
        if len(term) > MAX_TERM:
            problems.append(f"line {n}: longer than {MAX_TERM} characters")
            continue
        if term.lower() in seen:
            continue
        seen.add(term.lower())
        terms.append(term)
    if len(terms) > MAX_TERMS:
        problems.append(f"{len(terms)} terms: only the first {MAX_TERMS} are run")
        terms = terms[:MAX_TERMS]
    return terms, problems


def header(text: str) -> dict:
    """The "# title:" / "# description:" lines at the top of a list."""
    out = {}
    for line in (text or "").splitlines():
        if not line.startswith("#"):
            if line.strip():
                break
            continue
        m = _HEADER.match(line.strip())
        if m:
            out[m.group(1).lower()] = m.group(2).strip()
    return out


def _check_name(name: str) -> str:
    name = (name or "").strip()
    if not _NAME.fullmatch(name):
        raise KeywordError("name: 1-64 letters, digits, spaces, _ . - (starting with a letter or digit)")
    return name


def _file(directory: Path, name: str) -> Path:
    return directory / f"{name}.txt"


def _entry(list_id: str, name: str, text: str, scope: str, default_title: str = "") -> dict:
    h = header(text)
    return {"id": list_id, "name": name, "title": h.get("title") or default_title or name,
            "description": h.get("description", ""), "terms": len(parse(text)[0]), "stock": scope == "stock",
            "scope": scope}


def lists(case_dir: Optional[Path] = None) -> list[dict]:
    """Every list: {"id": "stock:<name>", "saved:<name>" or "case:iocs", name, title, description, terms, stock,
    scope ("stock", "saved", "case")}; the case's IOC list first, when case_dir has one."""
    out = []
    if case_dir is not None:
        try:
            out.append(_entry(CASE_ID, "IOCs", (case_dir / CASE_FILE).read_text(encoding="utf-8", errors="replace"),
                              "case", "This case's IOCs"))
        except OSError:
            pass
    for kind, directory in (("stock", STOCK_DIR), ("saved", user_dir())):
        try:
            files = sorted(directory.glob("*.txt"), key=lambda p: p.name.lower())
        except OSError:
            continue
        for f in files:
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            out.append(_entry(f"{kind}:{f.stem}", f.stem, text, kind))
    return out


def load(list_id: str, case_dir: Optional[Path] = None) -> str:
    if list_id == CASE_ID:
        try:
            if case_dir is None:
                raise OSError
            return (case_dir / CASE_FILE).read_text(encoding="utf-8", errors="replace")
        except OSError:
            raise KeywordError("this case has no IOC list yet") from None
    kind, _, name = (list_id or "").partition(":")
    if kind not in ("stock", "saved"):
        raise KeywordError("no such list")
    directory = STOCK_DIR if kind == "stock" else user_dir()
    path = _file(directory, _check_name(name))
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        raise KeywordError(f"no such list: {name}") from None


def _write(path: Path, text: str, expected: Optional[str] = None, label: str = "the list") -> None:
    """expected: the version the page saw (keywords.versions); a different one now -> KeywordConflict, nothing written."""
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        raise KeywordError(f"the list: text of at most {MAX_TEXT:,} characters")
    if not parse(text)[0]:
        raise KeywordError("the list has no terms")
    with _locked(path):
        _check_version(path, expected, label, text)
        tmp = path.with_name(f".{path.name}.new")
        tmp.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)


def save(name: str, text: str, expected: Optional[str] = None) -> dict:
    """Write a saved list (replacing one of that name: refused when expected isn't its version); returns its entry."""
    name = _check_name(name)
    _write(_file(user_dir(), name), text, expected, f"the saved list {name}")
    return next(x for x in lists() if x["id"] == f"saved:{name}")


def save_case(case_dir: Path, text: str, expected: Optional[str] = None) -> dict:
    """Write the case's IOC list (replacing it: refused when expected isn't its version); returns its entry."""
    _write(case_dir / CASE_FILE, text, expected, "this case's IOC list")
    return lists(case_dir)[0]


def _delete(path: Path, expected: Optional[str], label: str, missing: str) -> None:
    with _locked(path):
        _check_version(path, expected, label)
        try:
            path.unlink()
        except FileNotFoundError:
            raise KeywordError(missing) from None


def delete_case(case_dir: Path, expected: Optional[str] = None) -> None:
    _delete(case_dir / CASE_FILE, expected, "this case's IOC list", "this case has no IOC list")


def delete(name: str, expected: Optional[str] = None) -> None:
    name = _check_name(name)
    _delete(_file(user_dir(), name), expected, f"the saved list {name}", f"no saved list named {name}")


def pattern(term: str) -> str:
    """A term as a Hyperscan pattern matching it literally, ignoring case."""
    return "(?i)" + re.escape(term)


_SELECT = ("select k, Host, ArtifactType, count() as n, minIf(Timestamp, not NoTime) as first, "
           "maxIf(Timestamp, not NoTime) as last from (select arrayJoin({indices}) as k, Host, ArtifactType, Timestamp, "
           "NoTime from {table} where {where}) group by k, Host, ArtifactType")


def _query(ch: Any, cases, batch: list[str], filters: list[str], start, end, max_seconds: int, hyperscan: bool) -> list:
    from theramin_core.core import clickhouse_search as cs

    where, params = cs.where_clause(cases, "", filters, start, end)
    if hyperscan:
        params["kw"] = cs._array([pattern(t) for t in batch])
        indices = "multiMatchAllIndices(Body, {kw:Array(String)})"
    else:
        utf8 = "" if all(t.isascii() for t in batch) else "UTF8"
        params["kw"] = cs._array(batch)
        indices = (f"arrayFilter(i -> pos[i] > 0, arrayEnumerate(multiSearchAllPositionsCaseInsensitive{utf8}"
                   f"(Body, {{kw:Array(String)}}) as pos))")
        where += f" and multiSearchAnyCaseInsensitive{utf8}(Body, {{kw:Array(String)}})"
    _, rows = ch.query(_SELECT.format(indices=indices, table=cs.TABLE, where=where), params, max_seconds=max_seconds)
    return rows


def run(ch: Any, cases: list[str], terms: list[str], start: Optional[datetime] = None,
        end: Optional[datetime] = None, max_seconds: int = 300, filters: Optional[list[str]] = None) -> dict:
    """Each term's records in these Cases: {"results": [{term, hits, hosts: {host: n}, types: [(type, n)], first,
    last}] in the terms' order, "seconds", "scans", "matcher"}. Hits count records (a record naming a term twice
    counts once). filters: the record search's (field:value, -field:value), e.g. FILE_LISTING_FILTERS."""
    from theramin_core.core import clickhouse_search as cs

    t0 = time.time()
    found: dict[int, dict] = {}
    hyperscan, scans, b = True, 0, 0
    while b < len(terms):
        batch = terms[b:b + (MAX_TERMS if hyperscan else BATCH)]
        try:
            rows = _query(ch, cases, batch, list(filters or []), start, end, max_seconds, hyperscan)
        except cs.ClickHouseError as exc:
            if hyperscan and re.search(r"hyperscan|SSSE3|SUPPORT_IS_DISABLED", str(exc), re.I):
                hyperscan = False
                continue
            raise
        scans += 1
        for k, host, atype, n, first, last in rows:
            i = b + int(k) - 1
            r = found.setdefault(i, {"hits": 0, "hosts": {}, "types": {}, "first": None, "last": None})
            n = int(n)
            r["hits"] += n
            r["hosts"][host] = r["hosts"].get(host, 0) + n
            r["types"][atype] = r["types"].get(atype, 0) + n
            # minIf over no row with a time gives the epoch: not a time
            for key, v, better in (("first", first, min), ("last", last, max)):
                if v and not str(v).startswith("1970-01-01"):
                    r[key] = v if r[key] is None else better(r[key], v)
        b += len(batch)
    results = []
    for i, term in enumerate(terms):
        r = found.get(i, {"hits": 0, "hosts": {}, "types": {}, "first": None, "last": None})
        results.append({"term": term, "hits": r["hits"],
                        "hosts": dict(sorted(r["hosts"].items(), key=lambda x: (-x[1], x[0]))),
                        "types": sorted(r["types"].items(), key=lambda x: (-x[1], x[0])),
                        "first": r["first"], "last": r["last"]})
    return {"results": results, "seconds": round(time.time() - t0, 2), "scans": scans,
            "matcher": "Hyperscan" if hyperscan else "multiSearch"}
